# Render deployment and security configuration

This project is configured for authenticated-by-default operation. The RBAC and deployment-hardening branch has a passing GitHub Actions security and route test run. Merge it to `main` before expecting Render to deploy these changes.

## 1. Render service

- Repository: `KALEEKA-T/Threat-Intelligence-Integration-Dashboard`
- Branch: `main`
- Runtime: Python
- Build command: `pip install -r requirements.txt`
- Start command: `gunicorn app:app`

After pushing to `main`, Render should deploy the new commit automatically when auto-deploy is enabled. Otherwise use **Manual Deploy → Deploy latest commit**.

## 2. Required Render environment variables

Set these in **Render → your Web Service → Environment**. Values are secrets and must not be committed to GitHub.

| Key | Value / requirement |
|---|---|
| `FLASK_SECRET_KEY` | A long, random, persistent secret (do not rotate on every deploy; doing so invalidates sessions). |
| `DASHBOARD_USERNAME` | Your chosen administrator username (legacy-compatible). Alternatively use `DASHBOARD_ADMIN_USERNAME`. |
| `DASHBOARD_PASSWORD` | A unique administrator password of at least 16 characters (legacy-compatible). Alternatively use `DASHBOARD_ADMIN_PASSWORD`. |
| `PUBLIC_DEMO_MODE` | `false` for authenticated-only dashboard access. |
| `COOKIE_SECURE` | `true` on Render HTTPS. |
| `PUBLIC_DEMO_MODE` | `false` for authenticated-only dashboard access. |
| `DASHBOARD_ANALYST_USERNAME` | Optional separate read-only analyst account username. |
| `DASHBOARD_ANALYST_PASSWORD` | Optional separate read-only analyst password (at least 16 characters). |

The administrator account retains access to approved Splunk saved searches. The optional analyst account can view dashboard data but receives HTTP 403 for administrator-only Splunk endpoints. Configure distinct usernames and passwords for each role. For admin credentials, the existing `DASHBOARD_USERNAME` / `DASHBOARD_PASSWORD` names remain supported; the explicit `DASHBOARD_ADMIN_USERNAME` / `DASHBOARD_ADMIN_PASSWORD` names are also supported.

Do not use example values or share these values in screenshots, chat, source code, or commit history.

## 3. Optional Splunk connector

Only configure Splunk when the HTTPS endpoint is reachable from Render:

| Key | Value / requirement |
|---|---|
| `SPLUNK_HOST` | HTTPS base URL of the protected Splunk tunnel; no username, password, query string, or fragment in the URL. |
| `SPLUNK_TOKEN` | Splunk bearer token. Keep it only in Render's secret environment variables. |
| `SPLUNK_VERIFY_SSL` | `true` (recommended). |
| `NGROK_AUTH_USERNAME` | Optional ngrok Basic Auth username. |
| `NGROK_AUTH_PASSWORD` | Optional ngrok Basic Auth password; set together with the username. |

The ngrok credentials protect the tunnel endpoint; the Splunk token authenticates to Splunk. They are separate credentials. Do not disable TLS verification for a public deployment.

The dashboard only accepts predefined saved-search IDs. Arbitrary SPL submitted by a browser is rejected. Splunk search endpoints require an authenticated dashboard session and CSRF token.

## 4. Verify after deployment

1. Open the Render service URL and confirm it redirects to `/login`.
2. Sign in with the exact `DASHBOARD_USERNAME` and `DASHBOARD_PASSWORD` values configured in Render.
3. Confirm the dashboard loads and the sign-out control returns to the login page.
4. Open `/api/health`; it should return only `{"status":"ok"}`.
5. While signed out, dashboard data APIs and Splunk endpoints should reject access.
6. After signing in, Splunk should report unconfigured unless both `SPLUNK_HOST` and `SPLUNK_TOKEN` are set.

If login fails after changing environment variables, verify the key names and values in Render, save the changes, wait for the redeploy to finish, then clear cookies for the Render domain or use a private browser window. A changed `FLASK_SECRET_KEY` invalidates existing sessions.

## 5. Demo data and operational limits

Bundled events and indicators are synthetic demonstration data. The ATT&CK panel is an illustrative subset, not the complete MITRE ATT&CK knowledge base. Do not present this starter dataset as a live threat feed or as a production SOC data source.

Before production use, add persistent rate-limit storage, centralized audit logging, managed secret rotation, monitoring/alerting, and a controlled network path to Splunk. Do not expose the Splunk management API directly to the public internet.
