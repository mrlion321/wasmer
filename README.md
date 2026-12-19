# Nautica Master Load Balancer — Wasmer V3.1

Master reverse proxy for Wasmer/Node.js. The master runs on Wasmer while the backend Workers remain on Cloudflare.

Version marker: `v2026.12.19-wasmer-v3.1` — confirm it at `GET /__version` after deploy before debugging anything else.

## Architecture

Client -> Wasmer Master LB -> Cloudflare Worker backend

## V3.1 fixes (over V3)

- **Admin session fixed.** V3 built the session payload as `expiry.IP` and split on `.`, so every IPv4 session failed verification (login 200, then 401). V3.1 uses a JSON payload signed with HMAC; sessions are bound by signature + expiry, not client IP.
- **No default password.** `admin123` is gone from code and the login page. Admin stays disabled (503) until `ADMIN_PASSWORD` and `SESSION_SECRET` (min. 32 characters) are set in the platform environment. Set them yourself in Wasmer settings; never send them through chat.
- **Env vars honoured.** `BACKENDS`, `REQUEST_TIMEOUT_MS`, `HEALTH_TIMEOUT_MS`, `MAX_BACKEND_ATTEMPTS` and `MAX_REQUEST_BODY_BYTES` are now actually read (V3 ignored the first three). When `BACKENDS` is set it overrides the stored list and locks the admin backend editor, so the list survives redeploys on an ephemeral filesystem.
- **Truthful health.** `ok=true` only on a 2xx from `HEALTH_PATH`. A 404 is reported as `reachable:true, ok:false` with the real status, and does not mark the backend dead. 5xx/429/network errors still mark failures.
- **413 for oversized bodies** (V3 returned 500).
- **Backend hostnames are no longer public.** `/api/master/backends` requires an admin session. `/health` still reports counts only.
- **No POST/PATCH replay.** Non-idempotent requests are sent to one backend only; idempotent methods fail over up to `MAX_BACKEND_ATTEMPTS` (default 5). A final 5xx/429 is returned as-is instead of a generic 503.
- `X-Forwarded-For` is only trusted with `TRUST_PROXY=1` (set it only if the platform sets/strips that header itself).
- Passwords changed in the panel are stored as salted scrypt hashes (legacy V3 hashes are upgraded on login). Config file is written `0600`. Local/private/metadata backend hostnames are rejected. Security headers on local pages. Dockerfile runs as non-root with a healthcheck.

## Required environment

| Variable | Required | Notes |
|---|---|---|
| `ADMIN_PASSWORD` | for /admin | No default. Legacy name `DEFAULT_ADMIN_PASSWORD` also accepted. |
| `SESSION_SECRET` | for /admin | Random string, minimum 32 characters. |
| `PORT` | no | Wasmer injects it; fallback 8080. |
| `BACKENDS` | no | Comma-separated Worker hostnames; overrides stored config. |
| `HEALTH_PATH` | no | Default `/api/v1/myip`. |
| `REQUEST_TIMEOUT_MS` / `HEALTH_TIMEOUT_MS` | no | Defaults 10000 / 5000. |
| `MAX_BACKEND_ATTEMPTS` | no | Default 5. |
| `MAX_REQUEST_BODY_BYTES` | no | Default 16 MiB. |
| `DATA_DIR` / `CONFIG_FILE` | no | Default `/tmp/nautica-lb-data`. |
| `TRUST_PROXY` | no | `1` only if the platform manages `X-Forwarded-For`. |
| `PROXY_BANK_URL` / `DONATE_LINK` | no | Donate link must be https. |

Without the two admin variables the load balancer, `/sub` and `/health` still run; only `/admin` login is disabled.

## Default backends

The 14 Cloudflare Worker hostnames from the V3 configuration are kept unchanged in `server.js`. Note: on 2026-12-12, 13 of the 14 answered 404 on `/api/v1/myip` (only `fajar.masfajar0004.workers.dev` answered 200), so the admin health check will show them as reachable-but-not-ok until `HEALTH_PATH` points at an endpoint those Workers actually serve. That does not by itself prove their WebSocket proxying is down.

## Deploy

Upload/deploy `server.js` and `package.json` (plus `package-lock.json` if the platform installs dependencies). `Dockerfile` is included for container-based deployment.

1. Set `ADMIN_PASSWORD` and `SESSION_SECRET` in the Wasmer environment first.
2. Deploy, wait for Ready, open the deployment's actual Unique URL.
3. Confirm `/__version` shows `v2026.12.19-wasmer-v3.1`.
4. Test `/`, `/health`, `/sub`, `/admin` login, then the WebSocket endpoint with a real client config.

If `/` shows the Wasmer documentation/example-domain page, the request is not reaching this Node application — that is a Wasmer domain/alias routing issue, not load-balancer code.

## Admin notes

Open `/admin` and log in with `ADMIN_PASSWORD`. Changing the password in the panel stores a scrypt hash in `DATA_DIR`; on an ephemeral filesystem that change is lost on redeploy, so also update `ADMIN_PASSWORD` in the environment. The same applies to backend edits unless `BACKENDS` is set.

## Tests

`npm test` runs local smoke tests (version marker, admin disabled without secrets, login/session over IPv4, backend list auth, `BACKENDS` env, 413, `/sub` against a mock proxy bank). Live Wasmer routing and a real WebSocket client connection still need testing after deploy.
