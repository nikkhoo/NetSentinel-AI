# Cookies and HTTPS

## Current state (verified)
The deployment verified so far serves the application through nginx on **port 8080 over plain HTTP**.
**HTTPS has not been deployed or verified.**

## Policy (D-024)
**Authentication must not be exposed to public users over plain HTTP.** HTTPS must be deployed and verified
before production authentication (login, refresh cookie) is enabled for anyone outside a trusted network.

## What this means
- Over HTTP, passwords, access tokens and the refresh cookie travel **unencrypted**. Anyone who can observe the
  network path can read them. Use the application only on a trusted network or behind a VPN until HTTPS is in place.
- `COOKIE_SECURE` controls the `Secure` attribute of the refresh cookie. It **defaults to `false`** in every
  environment. Browsers refuse to store a `Secure` cookie received over HTTP, so setting it to `true` on an
  HTTP deployment would silently break session refresh.
- The cookie is always `HttpOnly` and `SameSite=Strict`, and is scoped to `/api/v1/auth`, regardless of this setting.

## HTTPS is required before enabling `Secure` cookies in production
1. Put a TLS-terminating reverse proxy in front of the frontend service (the application does not terminate TLS).
2. Verify it: `curl -I https://<your-host>/api/v1/system/health` returns `200` with a valid certificate.
3. Only then set `COOKIE_SECURE=true` in `.env` and restart the backend.
4. Verify it: after login, the `Set-Cookie: ns_refresh=...` response header contains `Secure`, and a page reload
   keeps the session.
5. Record the result in `PROJECT_STATUS.md` (until then the HTTPS path is **unverified**).

While `ENVIRONMENT=production` and `COOKIE_SECURE=false`, the backend logs a WARNING at startup (added in BC-T7,
when the cookie is introduced).
