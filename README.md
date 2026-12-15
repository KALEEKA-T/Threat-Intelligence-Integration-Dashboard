# Threat Intelligence Integration Dashboard

A Flask-based Security Operations Center (SOC) dashboard with a public, read-only showcase mode, synthetic lab telemetry, MITRE ATT&CK reference examples, and an optional server-side Splunk REST connector.

## Demo access and security model

The application defaults to `PUBLIC_DEMO_MODE=true` so a reviewer can open the dashboard directly without a login. In this mode, only the dashboard page and read-only synthetic-data APIs are public:

- `/`
- `/api/overview`
- `/api/events`
- `/api/indicators`
- `/api/techniques`
- `/api/health`

The Splunk status/search endpoints and logout remain protected. The public showcase does not query Splunk and does not expose real operational telemetry.

To switch to authenticated operator mode, set `PUBLIC_DEMO_MODE=false` and configure `FLASK_SECRET_KEY`, `DASHBOARD_USERNAME`, and `DASHBOARD_PASSWORD`. In that mode, the dashboard and data APIs require login.

Security controls:
- Session cookies are HttpOnly, Secure by default, SameSite=Lax, and expire after eight hours.
- CSRF tokens protect POST requests, including login and logout.
- Login and Splunk search endpoints are rate-limited.
- Arbitrary SPL from a browser is rejected. Only reviewed server-side saved searches are accepted: `failed_logins` and `top_sources`.
- Splunk bearer tokens are read only from server environment variables and are never sent to browser code.
- Splunk search is not part of the public showcase UI.

## Render configuration

For a public read-only portfolio demo, set:

- `PUBLIC_DEMO_MODE=true`
- `COOKIE_SECURE=true`
- `FLASK_SECRET_KEY`: a long random secret (recommended even in demo mode).

For authenticated operator mode, additionally set:
- `DASHBOARD_USERNAME`: a dedicated dashboard username.
- `DASHBOARD_PASSWORD`: a long, unique password.

Only configure the Splunk variables if the Splunk tunnel is running and you intend to enable operator-only Splunk queries:
- `SPLUNK_HOST`: HTTPS ngrok URL forwarding to the local Caddy proxy.
- `SPLUNK_TOKEN`: dedicated least-privilege Splunk bearer token.
- `SPLUNK_VERIFY_SSL=true`: keep TLS verification enabled.
- `NGROK_AUTH_USERNAME` and `NGROK_AUTH_PASSWORD`: set both only when ngrok is started with matching HTTP Basic Auth credentials.

Never commit secrets or paste them into source code. Rotate credentials if exposed in chat, screenshots, logs, or Git history. Do not use a publicly accessible Splunk tunnel without additional network restrictions and a least-privilege token.

Generate a Flask secret in PowerShell:
```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

## Local setup (PowerShell)

```powershell
py -m venv .venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:PUBLIC_DEMO_MODE = "true"
$env:COOKIE_SECURE = "false"
$env:FLASK_SECRET_KEY = python -c "import secrets; print(secrets.token_urlsafe(48))"
python app.py
```

Open `http://127.0.0.1:5000`. The local development server is for development only; Render runs Gunicorn via the Procfile.

## Automated tests

Run:
```powershell
python -m unittest discover -s tests -v
```

The tests cover public demo access, protected Splunk routes, CSRF rejection, and rejection of arbitrary SPL.

## Data provenance and limitations

- The bundled indicators and events are synthetic lab examples. They are not live threat intelligence and must not be treated as real IOCs.
- The ATT&CK panel contains four illustrative technique references, not the full MITRE ATT&CK knowledge base.
- The project report recorded a failed live MITRE TAXII request (HTTP 503); this repository does not claim a live TAXII feed.
- The sample event timestamps are static demo records, not a live event stream.

This is a portfolio demonstration and hardened starter baseline, not a production SOC platform or a substitute for a security review before ingesting real telemetry.
