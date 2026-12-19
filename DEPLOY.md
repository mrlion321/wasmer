# Wasmer V3.1 deployment checklist

1. In Wasmer env settings, set `ADMIN_PASSWORD` (your own password) and `SESSION_SECRET` (random, min. 32 characters). Do not send either through chat. There is no default password anymore.
2. Optional but recommended: set `BACKENDS` to your comma-separated Worker hostnames so the list survives redeploys.
3. Deploy `server.js` + `package.json` (+ `package-lock.json`) as a Node application. Let Wasmer provide `PORT`.
4. Wait until the deployment reports Ready, then open the deployment's actual Unique URL.
5. Confirm `/__version` shows `v2026.12.19-wasmer-v3.1`. If it shows anything else, the old deploy is still running.
6. Confirm `/` displays `Nautica Master Load Balancer`, `/health` reports the expected backend count, and `/sub` lists proxies.
7. Log in at `/admin`; the panel must load after login (this was broken in V3). Run CHECK ALL — backends answering 404 on `HEALTH_PATH` show as reachable with status 404, not OK.
8. Test the WebSocket route with a real client config (Trojan/VLESS/SS) on TLS 443 and NTLS 80.

If the generated alias shows `This domain is for use in documentation examples...`, use the deployment's Unique URL and inspect the Wasmer domain/alias configuration.
