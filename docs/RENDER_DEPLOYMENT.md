# Render deployment and Wazuh integration

The dashboard retains its Flask session security and Admin/Analyst roles. Wazuh integration is read-only: the Manager API supplies agent inventory, while the Indexer API supplies searchable alerts.

## 1. Render service

- Repository: \`KALEEKA-T/Threat-Intelligence-Integration-Dashboard\`
- Branch: merge the reviewed Wazuh integration branch into \`main\`
- Runtime: Python
- Build command: \`pip install -r requirements.txt\`
- Start command: \`gunicorn app:app\`

## 2. Dashboard environment variables

Set these in **Render → Web Service → Environment**. Do not commit real values.

| Key | Requirement |
|---|---|
| \`FLASK_SECRET_KEY\` | Long, random, persistent secret. |
| \`DASHBOARD_ADMIN_USERNAME\` | Unique dashboard administrator username. |
| \`DASHBOARD_ADMIN_PASSWORD\` | Unique administrator password (16+ characters). |
| \`DASHBOARD_ANALYST_USERNAME\` | Optional read-only analyst username. |
| \`DASHBOARD_ANALYST_PASSWORD\` | Optional analyst password (16+ characters). |
| \`PUBLIC_DEMO_MODE\` | \`false\` for authenticated-only access. |
| \`COOKIE_SECURE\` | \`true\` on Render HTTPS. |

The legacy \`DASHBOARD_USERNAME\` and \`DASHBOARD_PASSWORD\` aliases remain supported for the administrator.

## 3. Wazuh connectivity

Render cannot reach a Wazuh service bound to \`127.0.0.1\` inside your VirtualBox guest. The manager and indexer must each have a secure HTTPS route reachable from Render.

Required variables:

| Key | Purpose |
|---|---|
| \`WAZUH_API_URL\` | HTTPS base URL for Wazuh Manager API (normally port 55000). |
| \`WAZUH_API_USERNAME\` | Dedicated read-only Wazuh API user. |
| \`WAZUH_API_PASSWORD\` | Password for that API user. |
| \`WAZUH_INDEXER_URL\` | HTTPS base URL for Wazuh Indexer API (normally port 9200). |
| \`WAZUH_INDEXER_USERNAME\` | Dedicated read-only indexer user. |
| \`WAZUH_INDEXER_PASSWORD\` | Password for that indexer user. |
| \`WAZUH_ACCESS_CLIENT_ID\` | Optional Cloudflare Access service-token ID. |
| \`WAZUH_ACCESS_CLIENT_SECRET\` | Optional Cloudflare Access service-token secret. |
| \`WAZUH_VERIFY_SSL\` | Keep \`true\`. |
| \`WAZUH_CA_BUNDLE\` | Optional path to a trusted CA bundle if the endpoint uses a private CA. |

Configure both Cloudflare Access service-token variables together or leave both empty. The connector sends them as Access headers. Never put credentials or tokens in the repository, browser JavaScript, screenshots, or chat.

### Network security requirements

1. Do not expose ports 55000 or 9200 directly to the public internet.
2. Use a private tunnel with authentication (for example, Cloudflare Tunnel protected by Cloudflare Access service authentication).
3. Restrict the tunnel to the two required HTTPS services and only the Render client identity.
4. Create dedicated read-only identities. Do not use the Wazuh \`admin\` dashboard account or Indexer superuser for the application.
5. Keep TLS certificate verification enabled. Install the appropriate CA certificate rather than disabling verification.
6. Keep the Wazuh API and Indexer bound to loopback or a private interface; do not widen their listen addresses just to make Render connect.

The manager API provides endpoint inventory. The indexer stores and searches Wazuh alerts. Both connections are required for the complete live dashboard. If neither is configured, the application clearly labels its bundled data as synthetic demo data. If a connector is configured but unreachable, API routes return an error rather than silently presenting demo records as live telemetry.

## 4. Dashboard routes

- \`GET /api/health\`: minimal health response.
- \`GET /api/wazuh/status\`: reports whether each connector is configured; requires dashboard sign-in.
- \`GET /api/agents\`: read-only agent inventory.
- \`GET /api/events\`: latest Wazuh alerts when Indexer is configured; otherwise synthetic demo events.
- \`GET /api/overview\`: summary metrics.
- \`GET /api/wazuh/connection\`: live connectivity check; administrator only.

Analysts can view dashboard telemetry but cannot access administrator-only connection diagnostics. The browser cannot supply arbitrary Indexer queries.

## 5. Verify after deployment

1. Confirm Render has deployed the merged commit.
2. Open the Render URL and verify it redirects to \`/login\`.
3. Sign in as Admin and verify the Wazuh integration panel reports Manager and Indexer configuration.
4. Confirm \`/api/agents\` returns your enrolled endpoints and \`/api/events\` returns indexed alerts.
5. Sign in as Analyst and verify the dashboard is readable while \`/api/wazuh/connection\` returns HTTP 403.
6. Sign out and verify protected endpoints return HTTP 401.
7. Confirm \`/api/health\` returns only \`{"status":"ok"}\`.

## 6. Operational limitations

- Render free instances may sleep when idle; first request may be delayed.
- The local VirtualBox VM must be running for live telemetry to be available.
- Bundled IOC records and ATT&CK references remain illustrative demo data. They are not a live threat-intelligence feed.
- This is a portfolio lab, not a production SOC platform. Add persistent rate limiting, centralized audit logging, alert retention policies, monitoring, and a formal security review before production use.
