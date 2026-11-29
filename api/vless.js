// VLESS (TCP/UDP) over WebSocket — Vercel Serverless Function.
// Hand-written from the protocol spec. Zero dependencies, no frameworks,
// no templates, no copied project code.
//
// How it works:
//   1. Client opens a WebSocket to /api/vless (wss, port 443).
//   2. First binary message carries the VLESS request header:
//        [1B version][16B UUID][1B addonLen][addon][1B cmd][2B port]
//        [1B addrType][address][payload...]
//      cmd: 0x01 = TCP, 0x02 = UDP. addrType: 1 = IPv4, 2 = domain, 3 = IPv6.
//   3. UUID must match the UUID environment variable, otherwise the
//      socket is closed immediately.
//   4. Server replies with the 2-byte VLESS response header [0x00, 0x00]
//      and then relays bytes between the target and the client.
//   5. UDP packets inside the stream are each prefixed with a 2-byte
//      big-endian length, both directions.
//
// Notes:
//   - WebSocket framing (RFC 6455) is implemented by hand below.
//   - A Vercel Function is killed at maxDuration (see vercel.json), so a
//     single connection lives at most that long; clients must reconnect.
//   - Env: UUID (required) — the client UUID, e.g. a v4 UUID string.

import net from "node:net";
import dgram from "node:dgram";
import crypto from "node:crypto";

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_FRAME = 1024 * 1024; // chunk outbound WS frames at 1 MiB

function uuidToBytes(s) {
  const hex = String(s || "").replace(/-/g, "");
  if (!/^[0-9a-fA-F]{32}$/.test(hex)) return null;
  return Buffer.from(hex, "hex");
}

const EXPECTED_UUID = uuidToBytes(process.env.UUID);

// ---- WebSocket frame encoding (server -> client, never masked) ----
function wsFrame(payload, opcode = 0x02) {
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.from([0x80 | opcode, len]);
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x80 | opcode;
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x80 | opcode;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payload]);
}

// ---- VLESS request header parsing ----
// Returns null when more bytes are needed, or an object:
//   { command, port, host, headerLen, payload }
function parseVless(buf) {
  if (buf.length < 19) return null;
  const version = buf[0];
  if (version !== 0) return { error: "bad version" };
  const uuid = buf.subarray(1, 17);
  if (!EXPECTED_UUID || !uuid.equals(EXPECTED_UUID)) {
    return { error: "bad uuid" };
  }
  const addonLen = buf[17];
  const p = 18 + addonLen;
  if (buf.length < p + 4) return null;
  const command = buf[p];
  if (command !== 0x01 && command !== 0x02) {
    return { error: "bad command" };
  }
  const port = buf.readUInt16BE(p + 1);
  const atype = buf[p + 3];
  let host;
  let addrLen;
  if (atype === 1) {
    if (buf.length < p + 8) return null;
    host = Array.from(buf.subarray(p + 4, p + 8)).join(".");
    addrLen = 4;
  } else if (atype === 2) {
    if (buf.length < p + 5) return null;
    const l = buf[p + 4];
    if (buf.length < p + 5 + l) return null;
    host = buf.subarray(p + 5, p + 5 + l).toString("utf8");
    addrLen = 1 + l;
  } else if (atype === 3) {
    if (buf.length < p + 20) return null;
    const parts = [];
    for (let i = 0; i < 8; i++) {
      parts.push(buf.readUInt16BE(p + 4 + i * 2).toString(16));
    }
    host = parts.join(":");
    addrLen = 16;
  } else {
    return { error: "bad address type" };
  }
  const headerLen = p + 4 + addrLen;
  return { command, port, host, headerLen, payload: buf.subarray(headerLen) };
}

// ---- One proxied connection ----
function handleSocket(socket) {
  let incoming = Buffer.alloc(0); // raw WS bytes not yet framed
  let message = Buffer.alloc(0); // current reassembled WS message
  let stream = Buffer.alloc(0); // VLESS byte stream after WS unwrap
  let target = null; // net.Socket (TCP) or dgram.Socket (UDP)
  let headerParsed = false;
  let closed = false;

  function close() {
    if (closed) return;
    closed = true;
    try {
      socket.destroy();
    } catch {}
    try {
      target?.close?.();
    } catch {}
    try {
      target?.destroy?.();
    } catch {}
  }

  function sendWs(payload, opcode = 0x02) {
    if (closed) return;
    // Chunk large payloads so no single frame is huge.
    for (let off = 0; off < payload.length; off += MAX_FRAME) {
      const chunk = payload.subarray(off, off + MAX_FRAME);
      try {
        socket.write(wsFrame(chunk, opcode));
      } catch {
        close();
        return;
      }
    }
    if (payload.length === 0) {
      try {
        socket.write(wsFrame(payload, opcode));
      } catch {
        close();
      }
    }
  }

  // Feed unwrapped WS message bytes into the VLESS stream.
  function onMessageBytes(data) {
    stream = Buffer.concat([stream, data]);
    if (!headerParsed) {
      const parsed = parseVless(stream);
      if (parsed === null) return; // need more bytes
      if (parsed.error) {
        close();
        return;
      }
      headerParsed = true;
      stream = Buffer.from(parsed.payload);
      // 2-byte VLESS response header, then relay starts.
      sendWs(Buffer.from([0x00, 0x00]));
      if (parsed.command === 0x01) {
        startTcp(parsed.host, parsed.port);
      } else {
        startUdp(parsed.host, parsed.port);
      }
    }
    if (stream.length > 0) {
      if (target && target._isTcp) {
        try {
          target.write(stream);
        } catch {
          close();
        }
      } else if (target && target._isUdp) {
        // UDP: stream is a series of [2B len][packet]
        let buf = stream;
        while (buf.length >= 2) {
          const n = buf.readUInt16BE(0);
          if (buf.length < 2 + n) break;
          const pkt = buf.subarray(2, 2 + n);
          try {
            target.send(pkt, parsedUdpPort, parsedUdpHost);
          } catch {
            close();
            return;
          }
          buf = buf.subarray(2 + n);
        }
        stream = Buffer.from(buf);
        return;
      }
      stream = Buffer.alloc(0);
    }
  }

  let parsedUdpHost = "";
  let parsedUdpPort = 0;

  function startTcp(host, port) {
    const sock = net.connect(port, host);
    sock._isTcp = true;
    target = sock;
    sock.on("connect", () => {
      // Any bytes that arrived before connect completed are already in
      // `stream` handling above; nothing extra to flush here.
    });
    sock.on("data", (chunk) => sendWs(chunk));
    sock.on("error", () => close());
    sock.on("close", () => close());
  }

  function startUdp(host, port) {
    parsedUdpHost = host;
    parsedUdpPort = port;
    const sock = dgram.createSocket("udp4");
    sock._isUdp = true;
    target = sock;
    sock.on("message", (msg) => {
      const len = Buffer.alloc(2);
      len.writeUInt16BE(msg.length, 0);
      sendWs(Buffer.concat([len, msg]));
    });
    sock.on("error", () => close());
  }

  // ---- RFC 6455 frame parser (client -> server, masked) ----
  function onSocketData(chunk) {
    incoming = Buffer.concat([incoming, chunk]);
    for (;;) {
      if (incoming.length < 2) return;
      const fin = (incoming[0] & 0x80) !== 0;
      const opcode = incoming[0] & 0x0f;
      const masked = (incoming[1] & 0x80) !== 0;
      let len = incoming[1] & 0x7f;
      let off = 2;
      if (len === 126) {
        if (incoming.length < 4) return;
        len = incoming.readUInt16BE(2);
        off = 4;
      } else if (len === 127) {
        if (incoming.length < 10) return;
        len = Number(incoming.readBigUInt64BE(2));
        off = 10;
      }
      const maskLen = masked ? 4 : 0;
      if (incoming.length < off + maskLen + len) return;
      let payload = incoming.subarray(off + maskLen, off + maskLen + len);
      if (masked) {
        const mask = incoming.subarray(off, off + 4);
        const unmasked = Buffer.alloc(len);
        for (let i = 0; i < len; i++) unmasked[i] = payload[i] ^ mask[i % 4];
        payload = unmasked;
      }
      incoming = incoming.subarray(off + maskLen + len);

      if (opcode === 0x8) {
        // Close: echo a close frame and end.
        try {
          socket.write(wsFrame(Buffer.alloc(0), 0x08));
        } catch {}
        close();
        return;
      }
      if (opcode === 0x9) {
        // Ping -> Pong with identical payload.
        sendWs(payload, 0x0a);
        continue;
      }
      if (opcode === 0x0a) continue; // Pong, ignore.
      if (opcode === 0x01 || opcode === 0x02 || opcode === 0x00) {
        message = Buffer.concat([message, payload]);
        if (fin) {
          const full = message;
          message = Buffer.alloc(0);
          onMessageBytes(full);
          if (closed) return;
        }
        continue;
      }
      // Unknown opcode: drop the connection.
      close();
      return;
    }
  }

  socket.on("data", onSocketData);
  socket.on("error", () => close());
  socket.on("close", () => close());
}

// ---- Vercel entry point ----
export default function handler(req, res) {
  const upgrade = String(req.headers.upgrade || "").toLowerCase();
  if (upgrade !== "websocket") {
    res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("ok\n");
    return;
  }
  const key = req.headers["sec-websocket-key"];
  if (!key) {
    res.writeHead(400);
    res.end();
    return;
  }
  const accept = crypto
    .createHash("sha1")
    .update(key + WS_GUID)
    .digest("base64");
  const socket = req.socket;
  socket.write(
    "HTTP/1.1 101 Switching Protocols\r\n" +
      "Upgrade: websocket\r\n" +
      "Connection: Upgrade\r\n" +
      "Sec-WebSocket-Accept: " +
      accept +
      "\r\n\r\n"
  );
  handleSocket(socket);
}
