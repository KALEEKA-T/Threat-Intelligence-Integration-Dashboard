from flask import Flask, jsonify, render_template, request, session, redirect, url_for
from pathlib import Path
from functools import wraps
from collections import Counter
from datetime import timedelta
from urllib.parse import urlsplit
import hmac, json, os, secrets, time, logging
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from wazuh_client import WazuhManagerClient, WazuhIndexerClient, WazuhConfigurationError, WazuhConnectionError
from werkzeug.middleware.proxy_fix import ProxyFix

BASE = Path(__file__).resolve().parent
DATA = BASE / "data"
app = Flask(__name__)

# Render terminates TLS at its edge. Trust only the single proxy hop used by Render.
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
PUBLIC_DEMO_MODE = os.getenv("PUBLIC_DEMO_MODE", "false").lower() == "true"
flask_secret = os.getenv("FLASK_SECRET_KEY")
if not flask_secret and os.getenv("RENDER"):
    raise RuntimeError("FLASK_SECRET_KEY must be configured in Render environment variables.")
if not flask_secret:
    flask_secret = secrets.token_urlsafe(48)  # Local development fallback only.

app.config.update(
    SECRET_KEY=flask_secret,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "true").lower() == "true",
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    MAX_CONTENT_LENGTH=16 * 1024,
)
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["300 per hour"],
    storage_uri=os.getenv("RATELIMIT_STORAGE_URI", "memory://"),
)

PUBLIC_DEMO_PATHS = {"/", "/api/overview", "/api/events", "/api/indicators", "/api/techniques", "/api/agents", "/api/wazuh/status", "/api/correlation"}

def auth_accounts():
    """Return configured role accounts; legacy DASHBOARD_* variables remain the admin account."""
    accounts = {}
    admin_user = os.getenv("DASHBOARD_ADMIN_USERNAME") or os.getenv("DASHBOARD_USERNAME")
    admin_password = os.getenv("DASHBOARD_ADMIN_PASSWORD") or os.getenv("DASHBOARD_PASSWORD")
    analyst_user = os.getenv("DASHBOARD_ANALYST_USERNAME")
    analyst_password = os.getenv("DASHBOARD_ANALYST_PASSWORD")
    if admin_user and admin_password:
        accounts["admin"] = (admin_user, admin_password)
    if analyst_user and analyst_password:
        accounts["analyst"] = (analyst_user, analyst_password)
    return accounts

def auth_configured():
    return bool(app.config["SECRET_KEY"] and "admin" in auth_accounts())

def audit_event(event, role="anonymous"):
    # Render captures application logs; never log passwords, tokens, or request bodies.
    app.logger.info("security_event=%s role=%s remote_addr=%s", event, role, get_remote_address())

def require_admin(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not session.get("authenticated"):
            return jsonify({"error": "Authentication required"}), 401
        if session.get("role") != "admin":
            audit_event("admin_access_denied", session.get("role", "unknown"))
            return jsonify({"error": "Administrator role required"}), 403
        return fn(*args, **kwargs)
    return wrapped

def require_auth(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        # Only fixed, bundled synthetic data is available without a session.
        public_read_only = PUBLIC_DEMO_MODE and request.path in PUBLIC_DEMO_PATHS and not (WazuhManagerClient.is_configured() or WazuhIndexerClient.is_configured())
        if not session.get("authenticated") and not public_read_only:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required"}), 401
            return redirect(url_for("login", next=request.path))
        return fn(*args, **kwargs)
    return wrapped

def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]

@app.context_processor
def inject_csrf():
    return {"csrf_token": csrf_token}

@app.before_request
def security_gate():
    public_demo_endpoint = PUBLIC_DEMO_MODE and request.path in PUBLIC_DEMO_PATHS and not (WazuhManagerClient.is_configured() or WazuhIndexerClient.is_configured())
    if not auth_configured() and request.endpoint not in ("health", "static", "login") and not public_demo_endpoint:
        return jsonify({"error": "Dashboard authentication is not configured"}), 503
    if request.method in ("POST", "PUT", "PATCH", "DELETE") and (
        request.endpoint == "login" or session.get("authenticated")
    ):
        supplied = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
        expected = session.get("csrf_token", "")
        if not expected or not supplied or not hmac.compare_digest(expected, supplied):
            return jsonify({"error": "Invalid CSRF token"}), 400

@app.after_request
def security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    )
    if request.is_secure:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    if request.path.startswith("/api/") or request.path == "/login":
        response.headers["Cache-Control"] = "no-store"
    return response

def load_jsonl(name):
    path = DATA / name
    if not path.exists():
        return []
    with path.open(encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]

def demo_overview():
    indicators = load_jsonl("threat_intel.jsonl")
    events = load_jsonl("security_events.jsonl")
    techniques = load_jsonl("attack_techniques.jsonl")
    return {
        "indicator_count": len(indicators),
        "event_count": len(events),
        "technique_count": len(techniques),
        "failed_logins": sum(1 for e in events if "failed" in e.get("event_type", "").lower()),
        "blocked_events": sum(1 for e in events if e.get("action", "").lower() in ("denied", "blocked")),
        "severity_counts": dict(Counter(e.get("severity", "Unknown") for e in events)),
        "data_source": "synthetic_demo",
    }

def live_events():
    if not WazuhIndexerClient.is_configured():
        return None
    return WazuhIndexerClient().get_alerts()

def live_agents():
    if not WazuhManagerClient.is_configured():
        return None
    return WazuhManagerClient().get_agents()

def demo_agents():
    """Return clearly labelled synthetic endpoints for offline dashboard continuity."""
    return [
        {**agent, "data_source": "synthetic_demo", "is_live": False}
        for agent in load_jsonl("demo_agents.jsonl")
    ]

def overview():
    """Build a partial-success overview; one unavailable connector must not hide the other."""
    events = None
    agents = None
    manager_error = None
    indexer_error = None
    try:
        events = live_events()
    except (WazuhConfigurationError, WazuhConnectionError) as exc:
        indexer_error = str(exc)
        app.logger.warning("Overview Indexer source unavailable: %s", type(exc).__name__)
    try:
        agents = live_agents()
    except (WazuhConfigurationError, WazuhConnectionError) as exc:
        manager_error = str(exc)
        app.logger.warning("Overview Manager source unavailable: %s", type(exc).__name__)

    demo_events = load_jsonl("security_events.jsonl") if events is None else []
    effective_events = events if events is not None else demo_events
    effective_agents = agents if agents is not None else demo_agents()
    indicators = load_jsonl("threat_intel.jsonl")
    techniques = load_jsonl("attack_techniques.jsonl")
    return {
        "indicator_count": len(indicators),
        "event_count": len(effective_events),
        "technique_count": len(techniques),
        "failed_logins": sum(1 for e in effective_events if "failed" in e.get("event_type", "").lower() or "authentication" in e.get("event_type", "").lower()),
        "blocked_events": sum(1 for e in effective_events if e.get("action", "").lower() in ("denied", "blocked")),
        "severity_counts": dict(Counter(e.get("severity", "Unknown") for e in effective_events)),
        "agent_count": len(effective_agents),
        "active_agents": sum(1 for agent in effective_agents if str(agent.get("status", "")).lower() == "active"),
        "data_sources": {
            "events": "wazuh_indexer" if events is not None else "synthetic_demo",
            "agents": "wazuh_manager" if agents is not None else "synthetic_demo",
            "indicators": "synthetic_reference",
            "techniques": "bundled_reference",
        },
        "source_errors": {"manager": manager_error, "indexer": indexer_error},
    }

@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def login():
    if not auth_configured():
        return render_template("login.html", error="Administrator must configure dashboard credentials."), 503
    if request.method == "POST":
        matched_role = None
        for role, (configured_user, configured_password) in auth_accounts().items():
            user_ok = hmac.compare_digest(request.form.get("username", ""), configured_user)
            pass_ok = hmac.compare_digest(request.form.get("password", ""), configured_password)
            if user_ok and pass_ok:
                matched_role = role
                break
        if matched_role:
            session.clear()
            session["authenticated"] = True
            session["role"] = matched_role
            session["csrf_token"] = secrets.token_urlsafe(32)
            session.permanent = True
            audit_event("login_success", matched_role)
            return redirect(url_for("index"))
        audit_event("login_failure")
        time.sleep(0.5)
        return render_template("login.html", error="Invalid username or password."), 401
    return render_template("login.html")

@app.post("/logout")
@require_auth
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.get("/")
@require_auth
def index():
    return render_template("index.html")

@app.get("/api/overview")
@require_auth
def api_overview():
    try:
        return jsonify(overview())
    except (WazuhConfigurationError, WazuhConnectionError):
        return jsonify({"error": "Wazuh is configured but unavailable. Check the integration connection."}), 502

@app.get("/api/events")
@require_auth
def api_events():
    try:
        events = live_events()
        if events is not None:
            return jsonify([{**event, "data_source": "wazuh_indexer", "is_live": True} for event in events])
        return jsonify([{**event, "data_source": "synthetic_demo", "is_live": False} for event in load_jsonl("security_events.jsonl")])
    except (WazuhConfigurationError, WazuhConnectionError) as exc:
        app.logger.warning("Indexer unavailable; serving labelled demo events (%s)", type(exc).__name__)
        events = load_jsonl("security_events.jsonl")
        return jsonify([{**event, "data_source": "synthetic_demo", "is_live": False} for event in events])

@app.get("/api/agents")
@require_auth
def api_agents():
    try:
        agents = live_agents()
        if agents is not None:
            return jsonify([{**agent, "data_source": "wazuh_manager", "is_live": True} for agent in agents])
        return jsonify(demo_agents())
    except (WazuhConfigurationError, WazuhConnectionError) as exc:
        app.logger.warning("Manager unavailable; serving labelled demo agents (%s)", type(exc).__name__)
        return jsonify(demo_agents())

@app.get("/api/wazuh/status")
@require_auth
def wazuh_status():
    manager_configured = WazuhManagerClient.is_configured()
    indexer_configured = WazuhIndexerClient.is_configured()
    manager_reachable = False
    indexer_reachable = False
    if manager_configured:
        try:
            WazuhManagerClient().get_agents()
            manager_reachable = True
        except (WazuhConfigurationError, WazuhConnectionError):
            pass
    if indexer_configured:
        try:
            WazuhIndexerClient().get_alerts(limit=1)
            indexer_reachable = True
        except (WazuhConfigurationError, WazuhConnectionError):
            pass
    return jsonify({
        "manager_configured": manager_configured,
        "indexer_configured": indexer_configured,
        "manager_reachable": manager_reachable,
        "indexer_reachable": indexer_reachable,
        "live_alerts_enabled": indexer_reachable,
        "live_agents_enabled": manager_reachable,
    })

@app.get("/api/correlation")
@require_auth
def api_ioc_correlation():
    """Exact-match IOC correlation against available events; provenance is explicit."""
    try:
        events = live_events()
        event_source = "wazuh_indexer" if events is not None else "synthetic_demo"
        if events is None:
            events = load_jsonl("security_events.jsonl")
    except (WazuhConfigurationError, WazuhConnectionError) as exc:
        app.logger.warning("Correlation using synthetic demo events (%s)", type(exc).__name__)
        events = load_jsonl("security_events.jsonl")
        event_source = "synthetic_demo"

    indicators = load_jsonl("threat_intel.jsonl")
    matches = []
    for indicator in indicators:
        value = str(indicator.get("indicator", "")).strip().lower()
        if not value:
            continue
        for event in events:
            searchable = " ".join(str(event.get(key, "")) for key in (
                "source_ip", "destination_ip", "event_type", "details", "user", "agent_name", "location"
            )).lower()
            if value in searchable:
                matches.append({
                    "indicator": indicator.get("indicator"),
                    "indicator_type": indicator.get("type"),
                    "confidence": indicator.get("confidence"),
                    "severity": indicator.get("severity"),
                    "event": event,
                    "event_source": event_source,
                    "match_type": "exact_substring",
                })
    return jsonify({
        "source": event_source,
        "indicator_source": "synthetic_reference",
        "match_count": len(matches),
        "matches": matches,
        "note": "Exact string matches only. No match does not prove an indicator is benign; bundled indicators are synthetic examples.",
    })

@app.get("/api/indicators")
@require_auth
def api_indicators():
    return jsonify(load_jsonl("threat_intel.jsonl"))

@app.get("/api/techniques")
@require_auth
def api_techniques():
    return jsonify(load_jsonl("attack_techniques.jsonl"))

@app.get("/api/health")
def health():
    # Deliberately disclose no credential, integration, or deployment configuration.
    return jsonify({"status": "ok"})

@app.get("/api/wazuh/connection")
@require_admin
@require_auth
def wazuh_connection():
    try:
        manager_ok = WazuhManagerClient().check_connection() if WazuhManagerClient.is_configured() else False
        indexer_ok = WazuhIndexerClient().check_connection() if WazuhIndexerClient.is_configured() else False
        return jsonify({"manager": manager_ok, "indexer": indexer_ok})
    except (WazuhConfigurationError, WazuhConnectionError):
        return jsonify({"error": "Wazuh connection check failed. Check server-side configuration."}), 502

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")), debug=False)
