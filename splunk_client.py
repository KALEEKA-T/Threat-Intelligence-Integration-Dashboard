import os
import json
from urllib.parse import urlsplit
import requests

class SplunkClient:
    def __init__(self):
        self.host = os.environ["SPLUNK_HOST"].rstrip("/")
        self.token = os.environ["SPLUNK_TOKEN"]
        parsed = urlsplit(self.host)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("SPLUNK_HOST must be a clean HTTPS base URL without embedded credentials, query, or fragment.")
        self.verify = os.getenv("SPLUNK_VERIFY_SSL", "true").lower() not in ("false", "0", "no")
        # Optional ngrok Basic Auth is independent of the Splunk Bearer token.
        ngrok_user = os.getenv("NGROK_AUTH_USERNAME")
        ngrok_password = os.getenv("NGROK_AUTH_PASSWORD")
        if bool(ngrok_user) != bool(ngrok_password):
            raise ValueError("Both NGROK_AUTH_USERNAME and NGROK_AUTH_PASSWORD must be set together.")
        self.ngrok_auth = (ngrok_user, ngrok_password) if ngrok_user and ngrok_password else None

    def search(self, query):
        url = f"{self.host}/services/search/jobs/export"
        response = requests.post(
            url,
            headers={"Authorization": f"Bearer {self.token}", "Accept": "application/json"},
            auth=self.ngrok_auth,
            data={"search": query, "output_mode": "json"},
            timeout=(5, 30),
            verify=self.verify,
            allow_redirects=False,
        )
        if 300 <= response.status_code < 400:
            raise RuntimeError("Splunk tunnel returned a redirect; refusing to forward credentials.")
        response.raise_for_status()
        rows = []
        for line in response.text.splitlines():
            if line.strip():
                item = json.loads(line)
                if "result" in item:
                    rows.append(item["result"])
                    if len(rows) >= 200:
                        break
        return rows
