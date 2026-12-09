from flask import Flask, jsonify, render_template, request
from pathlib import Path
import json, os
from collections import Counter
from splunk_client import SplunkClient

BASE = Path(__file__).resolve().parent
DATA = BASE / "data"
app = Flask(__name__)

def load_jsonl(name):
    path = DATA / name
    if not path.exists():
        return []
    with path.open(encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]

def overview():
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
    }

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/overview")
def api_overview():
    return jsonify(overview())

@app.route("/api/events")
def api_events():
    return jsonify(load_jsonl("security_events.jsonl"))

@app.route("/api/indicators")
def api_indicators():
    return jsonify(load_jsonl("threat_intel.jsonl"))

@app.route("/api/techniques")
def api_techniques():
    return jsonify(load_jsonl("attack_techniques.jsonl"))

@app.route("/api/health")
def health():
    return jsonify({"status": "ok", "mode": "splunk" if os.getenv("SPLUNK_HOST") and os.getenv("SPLUNK_TOKEN") else "demo"})

@app.route("/api/splunk/status")
def splunk_status():
    configured = bool(os.getenv("SPLUNK_HOST") and os.getenv("SPLUNK_TOKEN"))
    return jsonify({"configured": configured, "message": "Splunk credentials configured server-side" if configured else "Demo mode: configure SPLUNK_HOST and SPLUNK_TOKEN to connect"})

@app.route("/api/splunk/search", methods=["POST"])
def splunk_search():
    body = request.get_json(silent=True) or {}
    query = str(body.get("query", "")).strip()
    if not query or not query.startswith("search"):
        return jsonify({"error": "Enter an SPL search beginning with 'search'."}), 400
    if not (os.getenv("SPLUNK_HOST") and os.getenv("SPLUNK_TOKEN")):
        return jsonify({"error": "Splunk is not configured. Dashboard is currently using synthetic demo data."}), 503
    try:
        rows = SplunkClient().search(query)
        return jsonify({"results": rows[:500], "count": len(rows)})
    except Exception as exc:
        app.logger.exception("Splunk search failed")
        return jsonify({"error": "Splunk request failed. Check server logs and connection settings."}), 502

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")), debug=False)
