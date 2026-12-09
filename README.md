# Threat Intelligence Integration Dashboard

A Flask-based SOC dashboard starter that brings together a small synthetic security-event dataset, an IOC inventory, MITRE ATT&CK reference mappings, and an optional Splunk REST search integration.

## What is included

- Overview metrics for events, indicators, failed logins, and denied activity.
- Security event stream and IOC inventory.
- MITRE ATT&CK technique reference panel.
- Server-side Splunk search endpoint. Credentials stay in environment variables and are never sent to the browser.
- Responsive dark SOC-style UI.

## Important data and integration notes

This repository is a **demonstration starter**, not a production threat-intelligence platform. Its bundled events and indicators are synthetic. The IP addresses use documentation-only ranges and the domains use the reserved `.example` namespace. The small bundled ATT&CK list is illustrative; it is not the complete 706-record reference set described in the project report.

The project report noted that a live MITRE TAXII request returned HTTP 503. This starter therefore does **not** claim a working live TAXII feed. A future connector should implement TAXII collection discovery, pagination, retries/backoff, and provenance logging, then be tested against an available TAXII server.

## Run locally

Python 3.10+ is recommended.

```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# Linux/macOS:
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000.

## Optional Splunk connection

Configure these variables on the server hosting Flask (never in frontend JavaScript or a committed `.env` file):

- `SPLUNK_HOST`: Splunk management URL, typically HTTPS on port 8089.
- `SPLUNK_TOKEN`: a dedicated, least-privilege Splunk bearer token.
- `SPLUNK_VERIFY_SSL`: keep `true` in normal deployments.

The Splunk host must be reachable from the deployed backend. The app's `/api/splunk/status` route reports whether credentials are configured. The `/api/splunk/search` route accepts POST JSON with an SPL query beginning with `search`.

Example query:

```spl
search index=* (sourcetype=linux_secure OR sourcetype=auth)
| where match(_raw, "(?i)failed password|authentication failure")
| stats count as failures by src
| where failures >= 5
| sort - failures
```

See [splunk/saved_searches.spl](splunk/saved_searches.spl) for additional example searches.

## Deploy

The included `Procfile` supports platforms that run a Gunicorn web process. Set the environment variables in the platform's secret/environment-variable settings, deploy this repository, and verify `/api/health`.

## Suggested production hardening

Before real use, add authentication and role-based authorization, CSRF protection for browser-driven actions, rate limiting, strict SPL allow-listing, audit logging, secure secret rotation, network restrictions to the Splunk management endpoint, and tests. Do not expose the Splunk token to the client. Do not upload real security logs or sensitive indicators into a public demo repository.
