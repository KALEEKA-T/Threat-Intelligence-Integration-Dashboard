# ThreatIntel - Threat Intelligence Integration Dashboard

ThreatIntel is a Flask-based security operations and threat-hunting platform combining IOC triage, MITRE ATT&CK investigation context, role-based analyst access, and **Wazuh 5.x** endpoint/security telemetry.

<p align="center">
  <a href="https://threat-intelligence-integration-dashboard.onrender.com/"><strong>Open Dashboard</strong></a>
  ·
  <a href="https://github.com/KALEEKA-T/Threat-Intelligence-Integration-Dashboard/actions"><strong>CI / Tests</strong></a>
  ·
  <a href="docs/RENDER_DEPLOYMENT.md"><strong>Deployment Guide</strong></a>
</p>

## Features

- SOC overview with event volume, severity, failed authentication, and blocked-activity metrics.
- Live Wazuh agent inventory from the Wazuh Manager API.
- Live security findings from the Wazuh Indexer API using the Wazuh 5 Common Schema.
- Searchable IOC, event, and endpoint inventories with click-through analyst investigation panels.
- Exact-match IOC-to-event correlation with explicit live-versus-synthetic source provenance.
- An illustrative MITRE ATT&CK technique reference with investigation context.
- Separate Admin and read-only Analyst dashboard roles.
- CSRF-protected sign-in/sign-out, secure sessions, rate limiting, and security headers.
- Bounded read-only Indexer queries; no browser-supplied arbitrary query language.
- Clearly labelled synthetic fallback records when live Wazuh connectors are not configured.


## Product direction

ThreatIntel is being developed as an analyst-focused SOC workspace. The following capabilities are the next planned upgrades; they are not represented as implemented until their code and tests are merged:

- **Threat hunting:** filter and pivot across events by time range, hostname, agent, user, source IP, severity, and rule ID.
- **IOC enrichment:** attach provider-backed reputation, confidence, first-seen/last-seen, and evidence links while preserving source attribution and handling unavailable providers safely.
- **Cross-source correlation:** connect Wazuh findings, endpoint identities, IOC observations, and ATT&CK technique mappings with explainable match reasons.
- **Detection analytics:** trend charts, top rules, affected endpoints, severity over time, and investigation queue summaries.
- **Incident cases:** analyst-owned case status, notes, evidence references, timeline, and audit history.
- **Reporting:** export a case summary and event evidence as CSV/JSON, with sensitive fields handled deliberately.

## Design principles

- Read-only access to Wazuh; no automated containment or destructive endpoint actions.
- Never label synthetic or reference records as live telemetry.
- Every enrichment and correlation result must show its source and matching rationale.
- Keep API credentials server-side; never expose secrets to browser JavaScript or commit them to Git.
- Test partial outages, empty results, malformed upstream responses, authorization boundaries, and data provenance.

## Architecture

```mermaid
flowchart LR
    A[Operator Browser] -->|HTTPS| B[Render Flask App]
    B --> C[Session Auth / CSRF / RBAC]
    C --> D[Dashboard UI and JSON API]
    D --> E[Wazuh Manager API]
    D --> F[Wazuh Indexer API]
    E --> G[Agent Inventory]
    F --> H[wazuh-findings-v5*]
    D --> I[Synthetic IOC and ATT&CK Reference Data]
    J[GitHub Actions] -->|Tests| B
```

The Manager API supplies endpoint inventory. The Indexer stores normalized events and detection findings. Wazuh 5.0 uses Wazuh Common Schema data streams; this connector queries `wazuh-findings-v5*` and maps fields such as `wazuh.rule.level`, `wazuh.agent.name`, `source.ip`, `user.name`, and `event.outcome`.

## Technology

- Python, Flask, Gunicorn
- Requests, Wazuh Manager REST API, Wazuh Indexer search API
- Flask-Limiter
- HTML, CSS, JavaScript, Chart.js
- Render, GitHub Actions

## Repository layout

```text
.
├── app.py
├── wazuh_client.py
├── collector.py
├── data/                 # Synthetic IOC, event, and ATT&CK demo records
├── templates/            # Dashboard and login pages
├── static/               # Dashboard styling
├── tests/                # Application and access-control tests
├── deploy/
│   └── Caddyfile         # Optional guarded local reverse proxy for a lab tunnel
├── docs/
│   └── RENDER_DEPLOYMENT.md
├── .env.example
├── requirements.txt
└── Procfile
```

## Run locally

PowerShell:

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

Open http://127.0.0.1:5000. To test authenticated mode, set the dashboard Admin credentials and set `PUBLIC_DEMO_MODE=false`.

## Wazuh configuration

See [the Render deployment and Wazuh connectivity guide](docs/RENDER_DEPLOYMENT.md) and copy the variable names from [.env.example](.env.example).

Two secure HTTPS connections are required for full live functionality:

1. Wazuh Manager API, normally port 55000, for enrolled agents.
2. Wazuh Indexer API, normally port 9200, for findings.

Use dedicated read-only identities and an authenticated private tunnel. For a VirtualBox lab, the repository includes a Caddy reverse proxy example that can be reached through an ngrok HTTPS endpoint using a separate shared header secret. Do not expose ports 55000 or 9200 directly to the public internet. Keep TLS verification enabled and supply a trusted CA bundle when needed. Never commit secrets.

The Render service cannot reach a VirtualBox guest's `127.0.0.1`; the tunnel must provide a secure route from Render to the VM. The VM must remain powered on for live data.

## API endpoints

| Endpoint | Purpose |
|---|---|
| `GET /api/health` | Minimal health response |
| `GET /api/overview` | Dashboard summary |
| `GET /api/events` | Wazuh findings or synthetic demo events |
| `GET /api/agents` | Wazuh agent inventory |
| `GET /api/indicators` | Synthetic IOC reference records |
| `GET /api/techniques` | Illustrative ATT&CK references |
| `GET /api/correlation` | Exact-match IOC correlation against the available event source, with provenance |
| `GET /api/wazuh/status` | Reports whether each connector is configured |
| `GET /api/wazuh/connection` | Admin-only live connectivity check |

All dashboard data routes require authentication except explicitly public demo routes when `PUBLIC_DEMO_MODE=true`. Analysts can view telemetry but cannot access Admin-only connection diagnostics.

## Tests

```powershell
python -m unittest discover -s tests -v
```

GitHub Actions runs the test suite on repository changes.

## Data provenance and limitations

- The bundled IOC records are synthetic reference examples, not live threat intelligence. IOC correlation is exact substring matching against event fields, not reputation enrichment or proof of compromise.
- Correlation reports whether its event source is the live Wazuh Indexer or the synthetic demo fallback. A missing match does not prove an indicator is benign.
- The ATT&CK panel is an illustrative subset, not a complete ATT&CK knowledge base.
- Live endpoint and finding data are only available when both Wazuh services are securely reachable and valid read-only credentials are configured.
- Render free services may sleep when idle. The local VirtualBox Wazuh VM must be running for live telemetry.
- This is a portfolio lab, not a production SOC platform. A production deployment needs persistent rate-limit storage, centralized audit logging, monitoring, retention policies, and a formal security review.

## Author

Kaleeka Tiwari · B.Tech Computer Science & Engineering (Cyber Security)  
GitHub: [KALEEKA-T](https://github.com/KALEEKA-T)
