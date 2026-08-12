# Pulse demo

Pulse is a standalone demo application. It stores no passwords or identity profiles. It delegates authentication to Aegis via OpenID Connect and keeps only an in-memory session.

Start your Aegis server with the example configuration, then run:

```bash
cd examples/pulse
npm run dev
```

Open http://localhost:3000. It uses the `app_pulse` client from the example config, with the callback `http://localhost:3000/auth/callback`.

Pulse has zero dependencies. It uses Node's native HTTP server, Web Crypto, SHA-256 PKCE, `fetch`, and URL APIs. Sessions reset on process restart.
