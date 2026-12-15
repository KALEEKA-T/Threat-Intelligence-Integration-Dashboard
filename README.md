# Threat Intelligence Integration Dashboard

**A security-operations dashboard demonstrating threat-indicator triage, security-event monitoring, MITRE ATT&CK context, secure operator access, and controlled Splunk integration.**

<p align="center">
  <a href="https://threat-intelligence-integration-dashboard.onrender.com/"><strong>🚀 Open Live Dashboard</strong></a>
  &nbsp;·&nbsp;
  <a href="https://github.com/KALEEKA-T/Threat-Intelligence-Integration-Dashboard/actions"><strong>CI / Security Tests</strong></a>
  &nbsp;·&nbsp;
  <a href="docs/RENDER_DEPLOYMENT.md"><strong>Deployment Guide</strong></a>
</p>

> **Live demo:** [https://threat-intelligence-integration-dashboard.onrender.com/](https://threat-intelligence-integration-dashboard.onrender.com/)  
> The hosted service is configured for authenticated access. A reviewer will need demo credentials from the project owner. Render's free web services can sleep when idle, so the first request may take around a minute to wake the service. The URL is the configured deployment address; check the Render service's **Live** status if it is temporarily unavailable.

## Project at a glance

| Area | Implementation |
|---|---|
| Application | Python Flask web application |
| UI | Responsive SOC-style dashboard |
| Deployment | Render Web Service |
| Server | Gunicorn WSGI |
| Security | Session authentication, CSRF protection, secure cookie settings, rate limits, security headers |
| Threat data | Clearly labelled synthetic IOC and security-event datasets |
| Threat framework | MITRE ATT&CK technique references (illustrative subset) |
| SIEM integration | Optional Splunk REST API connector using server-side bearer token |
| Automation | GitHub Actions security and application tests |

## What the dashboard demonstrates

- **SOC overview:** consolidated indicator, event, failed-login, blocked-event, and severity metrics.
- **Security event monitoring:** inspect the bundled event records and their severity and outcomes.
- **IOC inventory:** review IP and domain indicators with source, confidence, severity, and description.
- **MITRE ATT&CK context:** relate example activity to selected ATT&CK technique IDs and tactics.
- **Splunk integration:** optional server-side connector with two reviewed saved searches: failed-login activity and top event sources.
- **Role-based access:** separate administrator and optional read-only analyst accounts; analyst sessions cannot access Splunk status or saved-search endpoints.
- **Operator sign-in:** authenticated-by-default dashboard access with a protected logout flow.
- **API endpoints:** JSON endpoints for dashboard overview, events, indicators, techniques, Splunk status, and health.

## Security engineering

Security is part of the application design, not just the hosting configuration.

- **Authenticated by default:** private operator mode is the default. Configure a dashboard username and password in Render; no default credentials are shipped.
- **Role enforcement:** Admin and Analyst sessions are distinguished server-side; Splunk status and saved-search routes require the Admin role.
- **Session protection:** HttpOnly, Secure-by-default, SameSite=Lax cookies and an eight-hour session lifetime.
- **CSRF protection:** state-changing requests, including login and logout, require a session CSRF token.
- **Rate limiting:** login and Splunk search routes have additional endpoint-specific limits.
- **Restricted SIEM queries:** browser-submitted arbitrary SPL is rejected. The backend maps approved search IDs to fixed, reviewed SPL strings.
- **Secret handling:** Splunk bearer token and dashboard credentials are read from server environment variables, never embedded in frontend code.
- **Transport and response hardening:** HTTPS-only Splunk target validation, redirect refusal for credential-bearing requests, and security response headers.
- **Least-disclosure health endpoint:** health check returns a minimal status and does not expose configuration or secrets.

**Important:** this is a portfolio demonstration and a hardened starter baseline, not a production SOC platform. Before connecting real operational data, complete a deployment-specific security review, use persistent rate-limit storage, centralize audit logs, restrict network access to Splunk, and implement operational monitoring and secret rotation.

## Architecture

```mermaid
flowchart LR
    A[Operator Browser] -->|HTTPS| B[Render Web Service]
    B --> C[Flask Application]
    C --> D[Session Authentication and CSRF]
    C --> E[Dashboard UI and JSON APIs]
    E --> F[(Synthetic JSONL Demo Data)]
    C --> G[Saved Search Allowlist]
    G --> H[Splunk REST Connector]
    H -->|HTTPS + Bearer Token| I[Splunk via Protected Tunnel]
    J[GitHub Repository] --> K[GitHub Actions Tests]
    J -->|Deploy from main| B
```

## Technology stack

- **Backend:** Python, Flask
- **WSGI server:** Gunicorn
- **HTTP / SIEM client:** Requests, Splunk REST API
- **Abuse protection:** Flask-Limiter
- **Frontend:** HTML, CSS, JavaScript
- **Hosting:** Render
- **Source control and CI:** GitHub, GitHub Actions

## Repository structure

```text
.
├── app.py                     # Flask routes, auth, API and security controls
├── splunk_client.py           # Server-side Splunk REST client
├── collector.py               # Regenerates synthetic demonstration data
├── data/
│   ├── threat_intel.jsonl     # Synthetic IOC records
│   ├── security_events.jsonl  # Synthetic security events
│   └── attack_techniques.jsonl# Illustrative ATT&CK references
├── templates/                 # Dashboard and sign-in templates
├── static/                    # Dashboard styles and client-side assets
├── splunk/                    # Example saved-search definitions
├── tests/                     # Automated application/security tests
├── docs/
│   └── RENDER_DEPLOYMENT.md   # Hosting and environment setup
├── requirements.txt
├── Procfile
└── README.md
```

## Run locally (Windows PowerShell)

```powershell
git clone https://github.com/KALEEKA-T/Threat-Intelligence-Integration-Dashboard.git
cd Threat-Intelligence-Integration-Dashboard

py -m venv .venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\\.venv\\Scripts\\Activate.ps1

pip install -r requirements.txt

$env:PUBLIC_DEMO_MODE = "true"
$env:COOKIE_SECURE = "false"
$env:FLASK_SECRET_KEY = python -c "import secrets; print(secrets.token_urlsafe(48))"

python app.py
```

Open [http://127.0.0.1:5000](http://127.0.0.1:5000).

For local authenticated mode, configure `DASHBOARD_USERNAME` and `DASHBOARD_PASSWORD` (administrator) and optionally `DASHBOARD_ANALYST_USERNAME` and `DASHBOARD_ANALYST_PASSWORD` (read-only analyst), then set `PUBLIC_DEMO_MODE=false`. The local Flask development server is for development only; Render runs Gunicorn.

## Render deployment

The service is configured to deploy from the `main` branch.

- **Build command:** `pip install -r requirements.txt`
- **Start command:** `gunicorn app:app`
- **Required variables:** `FLASK_SECRET_KEY`, `DASHBOARD_USERNAME`, `DASHBOARD_PASSWORD`, `PUBLIC_DEMO_MODE=false`, `COOKIE_SECURE=true`

Optional Splunk variables:
- `SPLUNK_HOST`: HTTPS base URL of the protected tunnel.
- `SPLUNK_TOKEN`: dedicated least-privilege Splunk bearer token.
- `SPLUNK_VERIFY_SSL=true`: keep certificate verification enabled.
- `NGROK_AUTH_USERNAME` and `NGROK_AUTH_PASSWORD`: optional tunnel Basic Auth credentials; configure both or neither.

Never commit secrets. Full instructions and verification steps: [Render deployment guide](docs/RENDER_DEPLOYMENT.md).

## Automated tests

Run the application test suite locally:

```powershell
python -m unittest discover -s tests -v
```

GitHub Actions runs the repository's automated checks on pushes and pull requests. See the [Actions tab](https://github.com/KALEEKA-T/Threat-Intelligence-Integration-Dashboard/actions) for current run status.

## Data provenance and honest demo boundaries

- The bundled five indicators and six events are **synthetic lab examples**. They are not live threat intelligence and must not be treated as real IOCs.
- The ATT&CK panel contains four illustrative technique references, not the complete MITRE ATT&CK knowledge base.
- The project report recorded a failed live MITRE TAXII request (HTTP 503); this repository does not claim that a live TAXII feed is connected.
- The bundled timestamps are static demonstration records, not a live event stream.
- Splunk is optional and is only active when the operator configures a reachable HTTPS endpoint and a valid server-side token.

## Roadmap

- Persistent, centralized rate limiting and audit logging.
- Live, validated threat-intelligence ingestion with source attribution and feed-health monitoring.
- Scheduled event ingestion and normalization from real security telemetry.
- Expanded ATT&CK mapping with evidence-backed technique relationships.
- Deployment monitoring, alerting, and documented incident-response procedures.

## Author

**Kaleeka Tiwari**  
B.Tech Computer Science & Engineering — Cyber Security  
GitHub: [@KALEEKA-T](https://github.com/KALEEKA-T)

---

*Built as a hands-on cybersecurity, SIEM integration, secure web application, and cloud deployment portfolio project.*
