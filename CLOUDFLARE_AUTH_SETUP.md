# Optional: Permanent Sign-In (No 1-Hour Re-Tap) via Cloudflare Workers

GitHub Pages is a static host, so it cannot safely hold a Google OAuth **Client Secret** or long-lived **refresh_token**. Because of that, Google browser-only access tokens expire after **1 hour** (while PaisaPal skips `"Continue as …"` for the first ~55 minutes and goes straight to your PIN Lock screen).

If you ever want **days/weeks of zero re-login** on your mobile home-screen shortcut, add a tiny free **Cloudflare Worker** OAuth proxy:

## Architecture
```
PaisaPal (GitHub Pages)
   ──► POST /auth/exchange (authorization code) ──► Cloudflare Worker (stores Client Secret)
   ◄── HttpOnly Secure cookie + 1h access_token ◄── Google OAuth Token Endpoint
   ──► POST /auth/refresh (on cold open)        ──► Exchanges stored refresh_token silently
```

## Setup Overview (Free Tier — ~10 min)
1. **Google Cloud Console → Credentials → Web Client:**
   - Add Authorized redirect URI: `https://<your-worker>.workers.dev/auth/callback`
   - Copy the **Client Secret** (keep it ONLY in Cloudflare encrypted secrets, never in GitHub).
2. **Cloudflare Dashboard → Workers & Pages → Create Worker:**
   - Add encrypted secrets: `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `COOKIE_SECRET`, `ALLOWED_ORIGIN` (`https://harishmakena.github.io`).
   - Implement two routes:
     - `GET /auth/login` → redirects to Google OAuth with `access_type=offline&prompt=consent`.
     - `GET /auth/callback` → exchanges `code` for `refresh_token`, encrypts it into an `HttpOnly; SameSite=None; Secure` cookie (or Cloudflare KV keyed by session ID), and redirects back to `https://harishmakena.github.io/paisapal/`.
     - `POST /auth/refresh` → reads the `HttpOnly` cookie (validating `Origin === ALLOWED_ORIGIN`), returns a fresh 1-hour `access_token` JSON to `cloud-api.js`.
     - `POST /auth/logout` → revokes the token and clears the cookie.
3. **Update `config.js`:**
   - Add `AUTH_WORKER_URL: 'https://<your-worker>.workers.dev'` and keep the existing client-side flow as automatic fallback if unreachable.

> **Security rule:** Never commit `GOOGLE_CLIENT_SECRET` or any `refresh_token` to your GitHub repository. Only ever store secrets inside Cloudflare Worker Secrets.
