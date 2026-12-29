"""Read-only Wazuh 5.x clients for manager inventory and indexed alerts."""
import logging
import os
from urllib.parse import urlsplit

import requests

logger = logging.getLogger(__name__)


class WazuhConfigurationError(RuntimeError):
    """Raised when required Wazuh connection settings are invalid."""


class WazuhConnectionError(RuntimeError):
    """Raised when a Wazuh service cannot be reached safely."""


def _base_url(name):
    value = os.getenv(name, "").strip().rstrip("/")
    if not value:
        return ""
    parsed = urlsplit(value)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise WazuhConfigurationError(f"{name} must be an HTTPS base URL without embedded credentials, query, or fragment.")
    return value


def _verify_setting():
    # Keep TLS verification enabled. Supply a CA bundle when using a private CA.
    bundle = os.getenv("WAZUH_CA_BUNDLE", "").strip()
    return bundle or (os.getenv("WAZUH_VERIFY_SSL", "true").lower() not in ("false", "0", "no"))


def _access_headers():
    client_id = os.getenv("WAZUH_ACCESS_CLIENT_ID", "").strip()
    client_secret = os.getenv("WAZUH_ACCESS_CLIENT_SECRET", "").strip()
    if bool(client_id) != bool(client_secret):
        raise WazuhConfigurationError("Both WAZUH_ACCESS_CLIENT_ID and WAZUH_ACCESS_CLIENT_SECRET must be configured together.")
    headers = {"Accept": "application/json"}
    if client_id:
        headers["CF-Access-Client-Id"] = client_id
        headers["CF-Access-Client-Secret"] = client_secret
    tunnel_token = os.getenv("WAZUH_TUNNEL_TOKEN", "").strip()
    if tunnel_token:
        headers["X-Wazuh-Tunnel-Token"] = tunnel_token
    return headers


class WazuhManagerClient:
    """Read-only client for Wazuh Manager API (port 55000)."""

    @staticmethod
    def is_configured():
        return bool(os.getenv("WAZUH_API_URL") and os.getenv("WAZUH_API_USERNAME") and os.getenv("WAZUH_API_PASSWORD"))

    def __init__(self):
        self.base = _base_url("WAZUH_API_URL")
        self.username = os.getenv("WAZUH_API_USERNAME", "")
        self.password = os.getenv("WAZUH_API_PASSWORD", "")
        if not self.base or not self.username or not self.password:
            raise WazuhConfigurationError("WAZUH_API_URL, WAZUH_API_USERNAME, and WAZUH_API_PASSWORD are required.")
        self.verify = _verify_setting()
        self.headers = _access_headers()
        self.timeout = (5, 15)
        self.token = None

    def _request(self, method, path, **kwargs):
        if not self.token:
            try:
                auth = requests.post(
                    self.base + "/security/user/authenticate?raw=true",
                    headers=self.headers,
                    auth=(self.username, self.password),
                    timeout=self.timeout,
                    verify=self.verify,
                    allow_redirects=False,
                )
                if 300 <= auth.status_code < 400:
                    raise WazuhConnectionError("Wazuh API authentication redirected; refusing to forward credentials.")
                auth.raise_for_status()
                self.token = auth.text.strip()
                if not self.token or self.token.startswith("{"):
                    raise WazuhConnectionError("Wazuh API returned an invalid authentication response.")
            except requests.RequestException as exc:
                status = getattr(getattr(exc, "response", None), "status_code", None)
                logger.warning("Wazuh Manager authentication failed: exception=%s http_status=%s", type(exc).__name__, status)
                raise WazuhConnectionError("Unable to authenticate with Wazuh Manager API.") from exc
        headers = dict(self.headers)
        headers["Authorization"] = "Bearer " + self.token
        try:
            response = requests.request(
                method, self.base + path, headers=headers, timeout=self.timeout,
                verify=self.verify, allow_redirects=False, **kwargs
            )
            if 300 <= response.status_code < 400:
                raise WazuhConnectionError("Wazuh API redirected; refusing to forward credentials.")
            response.raise_for_status()
            return response.json()
        except requests.RequestException as exc:
            status = getattr(getattr(exc, "response", None), "status_code", None)
            logger.warning("Wazuh Manager API request failed: path=%s exception=%s http_status=%s", path.split("?", 1)[0], type(exc).__name__, status)
            raise WazuhConnectionError("Wazuh Manager API request failed.") from exc
        except ValueError as exc:
            raise WazuhConnectionError("Wazuh Manager API returned invalid JSON.") from exc

    def get_agents(self):
        # Avoid restrictive field projections: supported agent fields vary by Wazuh API version.
        # An unknown select field can make the complete inventory request fail with HTTP 400.
        payload = self._request("GET", "/agents?limit=500")
        data = payload.get("data", {})
        return data.get("affected_items", [])

    def check_connection(self):
        payload = self._request("GET", "/")
        return payload.get("error") == 0


class WazuhIndexerClient:
    """Read-only client for Wazuh Indexer search API (port 9200)."""

    @staticmethod
    def is_configured():
        return bool(os.getenv("WAZUH_INDEXER_URL") and os.getenv("WAZUH_INDEXER_USERNAME") and os.getenv("WAZUH_INDEXER_PASSWORD"))

    def __init__(self):
        self.base = _base_url("WAZUH_INDEXER_URL")
        self.username = os.getenv("WAZUH_INDEXER_USERNAME", "")
        self.password = os.getenv("WAZUH_INDEXER_PASSWORD", "")
        if not self.base or not self.username or not self.password:
            raise WazuhConfigurationError("WAZUH_INDEXER_URL, WAZUH_INDEXER_USERNAME, and WAZUH_INDEXER_PASSWORD are required.")
        self.verify = _verify_setting()
        self.headers = _access_headers()
        self.headers["Content-Type"] = "application/json"
        self.timeout = (5, 20)

    def _request(self, path, body=None):
        try:
            response = requests.post(
                self.base + path,
                headers=self.headers,
                auth=(self.username, self.password),
                json=body or {},
                timeout=self.timeout,
                verify=self.verify,
                allow_redirects=False,
            )
            if 300 <= response.status_code < 400:
                raise WazuhConnectionError("Wazuh Indexer redirected; refusing to forward credentials.")
            response.raise_for_status()
            return response.json()
        except requests.RequestException as exc:
            raise WazuhConnectionError("Wazuh Indexer request failed.") from exc
        except ValueError as exc:
            raise WazuhConnectionError("Wazuh Indexer returned invalid JSON.") from exc

    def get_alerts(self, limit=100):
        query = {
            "size": max(1, min(int(limit), 200)),
            "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}],
            "_source": [
                "@timestamp", "wazuh", "source", "destination", "user", "event", "message", "host", "observer", "process"
            ],
            "query": {"match_all": {}},
        }
        payload = self._request("/wazuh-findings-v5*/_search", query)
        hits = payload.get("hits", {}).get("hits", [])
        return [self._normalize(hit.get("_source", {})) for hit in hits]

    @staticmethod
    def _normalize(source):
        wazuh = source.get("wazuh") or {}
        rule = wazuh.get("rule") or {}
        agent = wazuh.get("agent") or {}
        source_ip = (source.get("source") or {}).get("ip", "—")
        user = (source.get("user") or {}).get("name", "—")
        level = str(rule.get("level") or "low").lower()
        severity = level.capitalize() if level in ("informational", "low", "medium", "high", "critical") else "Low"
        description = rule.get("title") or source.get("message") or "Wazuh security finding"
        event = source.get("event") or {}
        outcome = str(event.get("outcome", "")).lower()
        event_action = str(event.get("action", "")).lower()
        action = "Denied" if outcome == "failure" or any(word in event_action for word in ("deny", "block", "reject")) else "Detected"
        return {
            "timestamp": source.get("@timestamp", ""),
            "source_ip": source_ip,
            "event_type": str(description)[:180],
            "user": user,
            "action": action,
            "severity": severity,
            "agent_name": agent.get("name", "—"),
            "agent_id": agent.get("id", "000"),
            "rule_id": str(rule.get("id", "")),
            "rule_level": level,
            "location": (wazuh.get("protocol") or {}).get("location", ""),
            "details": str(source.get("message") or description)[:1000],
        }

    def check_connection(self):
        payload = self._request("/wazuh-findings-v5*/_search", {"size": 0, "query": {"match_none": {}}})
        return "hits" in payload
