# Threat Intelligence Integration Dashboard

Flask SOC dashboard with synthetic demo data and an optional server-side Splunk REST connector.

## Authentication and API protections

- Login is required for the dashboard and all data/API endpoints.
- Unauthenticated API requests return HTTP 401.
- Session cookies are HttpOnly, Secure by default, SameSite=Lax, and expire after eight hours.
- CSRF tokens protect login, logout, and POST requests.
- Login and Splunk search endpoints are rate-limited.
- Arbitrary SPL submitted by a browser is rejected. The client can request only two reviewed server-side saved searches: `failed_logins` and `top_sources`.
- Splunk tokens remain server-side and are never sent to browser code.

## Required Render environment variables

Set these in Render's service Environment settings. Never commit real secrets.

- `FLASK_SECRET_KEY`: long random secret (at least 32 random bytes).
- `DASHBOARD_USERNAME`: dedicated dashboard username.
- `DASHBOARD_PASSWORD`: long, unique dashboard password.
- `COOKIE_SECURE=true`: keep enabled for HTTPS hosting.
- `SPLUNK_HOST`: HTTPS ngrok URL forwarding to the Caddy proxy.
- `NGROK_AUTH_USERNAME` and `NGROK_AUTH_PASSWORD`: optional ngrok HTTP Basic Auth credentials; set both only if the ngrok tunnel is configured with `--basic-auth`.
- `SPLUNK_TOKEN`: dedicated least-privilege Splunk bearer token, sent as the `Authorization: Bearer` header to Splunk.
- `SPLUNK_VERIFY_SSL=true`: keep enabled.

For local HTTP-only development only, set `COOKIE_SECURE=false`. Never use this on a public deployment.

Generate a secret locally in PowerShell:
```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

## Approved Splunk searches

The browser submits a saved-search ID, not SPL text. Add searches only by reviewing fixed query strings in `SAVED_SEARCHES` in `app.py`.

- `failed_logins`: failed authentication events from the previous 24 hours, grouped by source, threshold five.
- `top_sources`: top 20 source addresses by event count in the previous 24 hours.

## Local setup

```powershell
python -m venv .venv
.venv\\Scripts\\Activate.ps1
pip install -r requirements.txt
$env:FLASK_SECRET_KEY = python -c "import secrets; print(secrets.token_urlsafe(48))"
$env:DASHBOARD_USERNAME = "your-admin-name"
$env:DASHBOARD_PASSWORD = "a-long-unique-password"
$env:COOKIE_SECURE = "false"
python app.py
```

Open `http://127.0.0.1:5000/login`.

## Deployment verification

1. Add all required variables in Render's Environment settings.
2. Keep TLS verification enabled; do not disable upstream certificate verification in Caddy.
3. Verify `/api/health` reports `auth_configured: true`.
4. Verify unauthenticated `/api/overview` returns 401.
5. Sign in and verify dashboard APIs work.
6. Verify an arbitrary `query` field is rejected and only the two approved search IDs are accepted.
7. Rotate any credential that was pasted into chat, committed, or exposed in screenshots/terminal recordings.

## Data limitations

Bundled events and indicators are synthetic. The ATT&CK list is a small illustrative subset, not the complete reference set. The project report noted a live MITRE TAXII request returned HTTP 503; this repository does not claim a live TAXII feed.

This is a hardened demo baseline, not a substitute for a security review before production security telemetry.
