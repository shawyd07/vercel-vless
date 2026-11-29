# vercel-vless

Hand-written VLESS (TCP/UDP) over WebSocket as a Vercel Serverless
Function. Zero dependencies, no frameworks, no templates.

## Files

- `api/vless.js` — the whole server: RFC 6455 WebSocket framing,
  VLESS header parsing, TCP relay (`net`) and UDP relay (`dgram`).
- `vercel.json` — function region `hkg1`, `maxDuration` 300.
- `package.json` — metadata only, no dependencies.

## Deploy

1. Create a GitHub repo with these files.
2. Sign up Vercel with GitHub (Hobby / free tier) and import the repo.
3. In the Vercel project settings set the environment variable:
   `UUID` = client UUID (v4), e.g. `d5130940-da86-4b32-b6f7-b0db6eb47673`
4. Deploy. The endpoint is `https://<project>.vercel.app/api/vless`.

## Client link

```
vless://<UUID>@<project>.vercel.app:443?encryption=none&security=tls&sni=<project>.vercel.app&type=ws&host=<project>.vercel.app&path=%2Fapi%2Fvless#Vercel-hkg1
```

## Limits (known)

- A Vercel Function is killed at `maxDuration`, so one connection lives
  at most 300 s; clients must reconnect.
- Hobby is a single region (`hkg1` here) with monthly usage caps.
- Running a proxy on Vercel may violate their acceptable-use rules and
  can get the account suspended; this is a personal-use experiment.
