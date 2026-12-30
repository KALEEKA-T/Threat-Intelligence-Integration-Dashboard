# ThreatIntel | SOC & Threat Intelligence Dashboard

<p align="center">
  <strong>A practical Security Operations Center (SOC) workspace integrating Wazuh telemetry, IOC triage, MITRE ATT&CK context, and analyst-focused investigations.</strong>
</p>

<p align="center">
  <a href="https://threat-intelligence-integration-dashboard.onrender.com/"><strong>Live Dashboard</strong></a>
  ·
  <a href="https://github.com/KALEEKA-T/ThreatIntel/actions"><strong>CI Pipeline</strong></a>
  ·
  <a href="docs/RENDER_DEPLOYMENT.md"><strong>Deployment Guide</strong></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Status-Completed-2ea44f?style=for-the-badge" alt="Project status: completed">
  <img src="https://img.shields.io/badge/Python-Flask-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python Flask">
  <img src="https://img.shields.io/badge/Security-Wazuh-005571?style=for-the-badge" alt="Wazuh integration">
  <img src="https://img.shields.io/badge/Deployment-Render-46E3B7?style=for-the-badge" alt="Render deployment">
</p>

## Project overview

ThreatIntel is a completed portfolio project built to demonstrate how endpoint telemetry and threat-reference data can be brought together in an analyst-oriented dashboard. The application uses a Python Flask backend, a browser-based SOC interface, and read-only integrations with Wazuh 5.x Manager and Indexer APIs.

The project was implemented, deployed, and manually verified by its author. The dashboard workspaces and Wazuh connectivity were checked in the deployed environment.

> **Project scope:** This is a security engineering and SOC portfolio lab, not a production SIEM or a substitute for a fully managed SOC.

## Live application

**[Launch ThreatIntel](https://threat-intelligence-integration-dashboard.onrender.com/)**

The public deployment may require the configured dashboard sign-in. Live Wazuh telemetry depends on the lab VM and its secure tunnel being online.

## Dashboard screenshots

The following screenshots were captured from the deployed ThreatIntel dashboard and added to this repository.

<p align="center">
  <img src="screenshots/5d3c80e3-8b5e-4f16-a17b-20b0ab8c72b1.webp" alt="ThreatIntel dashboard screenshot 1" width="100%">
</p>

<p align="center">
  <img src="screenshots/8fe7b79c-c758-459f-8bff-75e45502c28e.webp" alt="ThreatIntel dashboard screenshot 2" width="100%">
</p>

<p align="center">
  <img src="screenshots/944805e6-39e9-4fc5-a8fd-4838155b3e84.webp" alt="ThreatIntel dashboard screenshot 3" width="100%">
</p>

<p align="center">
  <img src="screenshots/f84fb34c-bc7b-42ad-83ad-ccd43556c15e.webp" alt="ThreatIntel dashboard screenshot 4" width="100%">
</p>

## Core workspaces

| Workspace | What it provides |
|---|---|
| **Overview** | Consolidated SOC metrics, event severity and outcome charts, IOC totals, and endpoint counts. |
| **Security Events** | Searchable event records with source, identity, action, severity, and analyst investigation details. |
| **IOC Inventory** | Searchable indicator records, confidence and severity context, and triage guidance. |
| **MITRE ATT&CK** | An illustrative technique reference with tactic and investigation context. |
| **Wazuh Agents** | Endpoint inventory including agent ID, hostname, IP, operating system, version, status, and keepalive information. |
| **Wazuh Integration** | Manager and Indexer reachability, agent and event counts, data-source provenance, connector capabilities, and data-quality checks. |

## Security engineering features

- **Wazuh Manager API:** Retrieves endpoint inventory from the Manager service.
- **Wazuh Indexer API:** Reads normalized security findings from the Wazuh 5 Common Schema data stream.
- **IOC-to-event correlation:** Performs exact-substring matching against available event fields and reports the event source.
- **Data provenance:** Distinguishes live Wazuh telemetry from bundled synthetic reference records.
- **Role-based access:** Supports separate Admin and read-only Analyst accounts.
- **Session and request protection:** CSRF validation, secure session-cookie settings, login rate limiting, and security response headers.
- **Read-only integration:** No automated blocking, isolation, or destructive endpoint actions are performed.
- **Graceful connector reporting:** Manager and Indexer reachability are represented independently.

## Architecture

```mermaid
flowchart LR
    A[Analyst Browser] -->|HTTPS| B[Render - Flask Application]
    B --> C[Session Authentication / RBAC / CSRF]
    C --> D[Dashboard UI and JSON API]
    D --> E[Wazuh Manager API]
    D --> F[Wazuh Indexer API]
    E --> G[Endpoint Inventory]
    F --> H[Wazuh Findings]
    D --> I[Synthetic IOC and ATT&CK Reference Data]
    J[GitHub Actions] --> K[Automated Tests]
```

### Data flow

1. An authenticated analyst opens the dashboard.
2. The Flask application requests endpoint inventory from the Wazuh Manager API.
3. The application queries the Wazuh Indexer for recent findings.
4. Backend routes normalize the returned data for the dashboard.
5. The UI displays connector status and source provenance alongside the records.
6. IOC correlation compares bundled reference indicators with fields in the available event set.

## Technology stack

| Layer | Technologies |
|---|---|
| Backend | Python, Flask, Gunicorn |
| Security telemetry | Wazuh 5.x Manager API and Indexer API |
| Frontend | HTML5, CSS3, JavaScript, Chart.js |
| Security controls | Flask-Limiter, CSRF validation, secure sessions, RBAC, HTTP security headers |
| Data | JSONL reference datasets and Wazuh findings |
| Deployment | Render |
| Quality checks | GitHub Actions, Python unittest |

## Repository structure

```text
ThreatIntel/
├── app.py                     # Flask application and API routes
├── wazuh_client.py            # Read-only Wazuh Manager / Indexer clients
├── collector.py               # Collection utilities
├── data/
│   ├── threat_intel.jsonl     # Synthetic IOC reference records
│   ├── security_events.jsonl  # Synthetic event fallback records
│   └── attack_techniques.jsonl# Illustrative ATT&CK reference subset
├── templates/
│   ├── index.html             # SOC dashboard and analyst workspaces
│   └── login.html             # Authentication interface
├── static/
│   └── style.css              # Dashboard styles
├── tests/
│   ├── test_app.py            # Application and access-control tests
│   └── test_wazuh_client.py   # Wazuh client tests
├── deploy/
│   └── Caddyfile              # Optional guarded lab reverse proxy
├── docs/
│   └── RENDER_DEPLOYMENT.md   # Deployment and Wazuh connectivity guide
├── .env.example               # Environment variable reference (no secrets)
├── requirements.txt
├── runtime.txt
└── Procfile
```

## Run locally

### 1. Clone the repository

```powershell
git clone https://github.com/KALEEKA-T/ThreatIntel.git
cd ThreatIntel
```

### 2. Create a virtual environment

```powershell
py -m venv .venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 3. Start in local demo mode

```powershell
$env:PUBLIC_DEMO_MODE = "true"
$env:COOKIE_SECURE = "false"
$env:FLASK_SECRET_KEY = python -c "import secrets; print(secrets.token_urlsafe(48))"
python app.py
```

Open **http://127.0.0.1:5000**.

For authenticated mode and live Wazuh integration, configure the variables documented in [.env.example](.env.example). Do not commit real credentials.

## Wazuh integration and deployment

See the [Render and Wazuh deployment guide](docs/RENDER_DEPLOYMENT.md).

The full live integration uses two separate HTTPS connections:

- **Manager API** (commonly port 55000): agent inventory.
- **Indexer API** (commonly port 9200): security findings.

The lab uses dedicated read-only identities and a guarded tunnel between the hosted Flask service and the VirtualBox Wazuh environment. Do not expose the Manager or Indexer ports directly to the public internet. Keep credentials server-side and never commit tunnel tokens, passwords, API keys, or private certificates.

The VirtualBox Wazuh VM must be running and reachable for live telemetry. **The dashboard and Wazuh Integration workspace remain demonstrable when the VM or tunnel is offline:** the integration page displays an explicit offline demo mode, simulated Manager and Indexer states, sample endpoint/event counts, and data-quality notes. Event records and endpoint inventory fall back to bundled synthetic data, while indicators and ATT&CK reference content remain available. Every fallback record is marked `synthetic_demo` / `is_live: false`; the UI does not claim that a real Wazuh connection exists.

## API reference

| Method and route | Purpose |
|---|---|
| `GET /api/health` | Application health response |
| `GET /api/overview` | SOC overview metrics |
| `GET /api/events` | Live Wazuh findings or labelled synthetic fallback events |
| `GET /api/agents` | Wazuh endpoint inventory |
| `GET /api/indicators` | IOC reference inventory |
| `GET /api/techniques` | ATT&CK reference subset |
| `GET /api/correlation` | IOC-to-event exact-match results with provenance |
| `GET /api/wazuh/status` | Manager and Indexer configuration/reachability |
| `GET /api/wazuh/connection` | Admin-only live connection diagnostics |

## Testing

Run the automated test suite:

```powershell
python -m unittest discover -s tests -v
```

GitHub Actions runs the repository test workflow on code changes. See the [Actions history](https://github.com/KALEEKA-T/ThreatIntel/actions).

## Data provenance, limitations, and responsible use

- The bundled IOC records are **synthetic training references**, not verified malicious indicators or live reputation intelligence.
- The ATT&CK content is an illustrative subset, not the complete MITRE ATT&CK knowledge base.
- IOC correlation uses exact-substring matching. A match is a lead for analyst review, not proof of compromise; a missing match does not establish that an indicator is benign.
- Live findings and endpoint records depend on configured, reachable Wazuh services; when unavailable, the dashboard and Wazuh Integration workspace use clearly labelled synthetic offline demo records and simulated connector states instead.
- Render free-tier services may sleep when idle; the local Wazuh VM must remain powered on for live lab telemetry.
- A production SOC deployment would additionally require persistent rate-limit storage, centralized audit logging, monitoring, retention controls, operational runbooks, and a formal security review.

## Author

**Kaleeka Tiwari**  
B.Tech, Computer Science & Engineering (Cyber Security)  
[GitHub Profile](https://github.com/KALEEKA-T)

---

<p align="center"><strong>ThreatIntel — Completed SOC / Threat Intelligence Portfolio Project</strong></p>
