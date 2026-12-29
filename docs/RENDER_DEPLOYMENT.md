# Render deployment and Wazuh integration

The dashboard retains its Flask session security and Admin/Analyst roles. Wazuh integration is read-only: the Manager API supplies agent inventory, while the Indexer API supplies searchable alerts.

## 1. Render service

- Repository: `KALEEKA-T/Threat-Intelligence-Integration-Dashboard`
- Branch: merge the reviewed Wazuh integration branch into `main`
- Runtime: Python
- Build command: `pip install -r requirements.txt`
- Start command: `gunicorn app:app`

## 2. Dashboard environment variables

Set these in **Render → Web Service → Environment**. Do not commit real values.

| Key | Requirement |
|---|---|
| `FLASK_SECRET_KEY` | Long, random, persistent secret. |
| `DASHBOARD_ADMIN_USERNAME` | Unique dashboard administrator username. |
| `DASHBOARD_ADMIN_PASSWORD` | Unique administrator password (16+ characters). |
| `DASHBOARD_ANALYST_USERNAME` | Optional read-only analyst username. |
| `DASHBOARD_ANALYST_PASSWORD` | Optional analyst password (16+ characters). |
| `PUBLIC_DEMO_MODE` | `false` for authenticated-only access. |
| `COOKIE_SECURE` | `true` on Render HTTPS. |

The legacy `DASHBOARD_USERNAME` and `DASHBOARD_PASSWORD` aliases remain supported for the administrator.

## 3. Wazuh connectivity

Render cannot reach a Wazuh service bound to `127.0.0.1` inside your VirtualBox guest. The manager and indexer must each have a secure HTTPS route reachable from Render.

Required variables:

| Key | Purpose |
|---|---|
| `WAZUH_API_URL` | HTTPS base URL for Wazuh Manager API (normally port 55000). |
| `WAZUH_API_USERNAME` | Dedicated read-only Wazuh API user. |
| `WAZUH_API_PASSWORD` | Password for that API user. |
| `WAZUH_INDEXER_URL` | HTTPS base URL for Wazuh Indexer API (normally port 9200). |
| `WAZUH_INDEXER_USERNAME` | Dedicated read-only indexer user. |
| `WAZUH_INDEXER_PASSWORD` | Password for that indexer user. |
| `WAZUH_ACCESS_CLIENT_ID` | Optional Cloudflare Access service-token ID. |
| `WAZUH_ACCESS_CLIENT_SECRET` | Optional Cloudflare Access service-token secret. |
| `WAZUH_TUNNEL_TOKEN` | Optional shared header secret for the included Caddy reverse proxy; set it when using that proxy.
| `WAZUH_VERIFY_SSL` | Keep `true`. |
| `WAZUH_CA_BUNDLE` | Optional path to a trusted CA bundle if the endpoint uses a private CA. |

Configure both Cloudflare Access service-token variables together or leave both empty. The connector sends them as Access headers. The Caddy lab proxy uses the separate `WAZUH_TUNNEL_TOKEN` header. Never put credentials or tokens in the repository, browser JavaScript, screenshots, or chat.

### Single-endpoint tunnel option for a VirtualBox lab

This repository includes \`deploy/Caddyfile\` for a local reverse proxy. It exposes only two path-routed services and requires a separate shared header secret, so the Wazuh Manager API's own Basic authentication can continue to work.

1. Install Caddy in the Ubuntu VM and copy \`deploy/Caddyfile\` to a location on that VM.
2. Generate a long random value for \`WAZUH_TUNNEL_TOKEN\`. Keep it private; use the same value in the Caddy process and Render environment.
3. In the Ubuntu VM SSH terminal, start Caddy with that variable exported:
   \`\`\`bash
   export WAZUH_TUNNEL_TOKEN='your-long-random-value'
   caddy run --config /path/to/Caddyfile
   \`\`\`
4. Add a VirtualBox NAT port-forwarding rule: host address \`127.0.0.1\`, host port \`8080\`, guest port \`8080\`.
5. In Windows PowerShell, run \`ngrok http 127.0.0.1:8080\`. Keep this terminal open while the dashboard needs live telemetry.
6. Copy the HTTPS forwarding hostname shown by ngrok. In Render, set:
   - \`WAZUH_API_URL=https://<ngrok-hostname>/manager\`
   - \`WAZUH_INDEXER_URL=https://<ngrok-hostname>/indexer\`
   - \`WAZUH_TUNNEL_TOKEN\` to the same private value used by Caddy.
7. Configure the dedicated read-only Wazuh Manager API and Indexer credentials below. Never use the Wazuh dashboard \`admin\` account or the Indexer superuser.

The tunnel exposes only the proxy's port 8080. The proxy checks \`X-Wazuh-Tunnel-Token\` before forwarding requests, and the application still authenticates independently to each Wazuh service. The Wazuh service ports 55000 and 9200 remain local to the VM. Caddy's \`tls_insecure_skip_verify\` is used only on the loopback origin connections to the VM's self-signed Wazuh certificates; the Render-to-ngrok HTTPS connection remains certificate-verified.

### Network security requirements

1. Do not expose ports 55000 or 9200 directly to the public internet.
2. Use a private tunnel with authentication (for example, Cloudflare Tunnel protected by Cloudflare Access service authentication).
3. Restrict the tunnel to the two required HTTPS services and only the Render client identity.
4. Create dedicated read-only identities. Do not use the Wazuh `admin` dashboard account or Indexer superuser for the application.
5. Keep TLS certificate verification enabled. Install the appropriate CA certificate rather than disabling verification.
6. Keep the Wazuh API and Indexer bound to loopback or a private interface; do not widen their listen addresses just to make Render connect.

The manager API provides endpoint inventory. The indexer stores and searches Wazuh alerts. Both connections are required for the complete live dashboard. If neither is configured, the application clearly labels its bundled data as synthetic demo data. If a connector is configured but unreachable, API routes return an error rather than silently presenting demo records as live telemetry.

## 4. Dashboard routes

- `GET /api/health`: minimal health response.
- `GET /api/wazuh/status`: reports whether each connector is configured; requires dashboard sign-in.
- `GET /api/agents`: read-only agent inventory.
- `GET /api/events`: latest Wazuh alerts when Indexer is configured; otherwise synthetic demo events.
- `GET /api/overview`: summary metrics.
- `GET /api/wazuh/connection`: live connectivity check; administrator only.

Analysts can view dashboard telemetry but cannot access administrator-only connection diagnostics. The browser cannot supply arbitrary Indexer queries.

## 5. Verify after deployment

1. Confirm Render has deployed the merged commit.
2. Open the Render URL and verify it redirects to `/login`.
3. Sign in as Admin and verify the Wazuh integration panel reports Manager and Indexer configuration.
4. Confirm `/api/agents` returns your enrolled endpoints and `/api/events` returns indexed alerts.
5. Sign in as Analyst and verify the dashboard is readable while `/api/wazuh/connection` returns HTTP 403.
6. Sign out and verify protected endpoints return HTTP 401.
7. Confirm `/api/health` returns only `{"status":"ok"}`.

## 6. Operational limitations

- Render free instances may sleep when idle; first request may be delayed.
- The local VirtualBox VM must be running for live telemetry to be available.
- Bundled IOC records and ATT&CK references remain illustrative demo data. They are not a live threat-intelligence feed.
- This is a portfolio lab, not a production SOC platform. Add persistent rate limiting, centralized audit logging, alert retention policies, monitoring, and a formal security review before production use.
