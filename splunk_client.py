import os
import requests

class SplunkClient:
    def __init__(self):
        self.host = os.environ["SPLUNK_HOST"].rstrip("/")
        self.token = os.environ["SPLUNK_TOKEN"]
        self.verify = os.getenv("SPLUNK_VERIFY_SSL", "true").lower() not in ("false", "0", "no")
        # Optional ngrok HTTP Basic Auth is independent of Splunk's Bearer token.
        ngrok_user = os.getenv("NGROK_AUTH_USERNAME")
        ngrok_password = os.getenv("NGROK_AUTH_PASSWORD")
        if bool(ngrok_user) != bool(ngrok_password):
            raise ValueError("Both NGROK_AUTH_USERNAME and NGROK_AUTH_PASSWORD must be set together.")
        self.ngrok_auth = (ngrok_user, ngrok_password) if ngrok_user and ngrok_password else None

    def search(self, query):
        url = f"{self.host}/services/search/jobs/export"
        response = requests.post(
            url,
            headers={"Authorization": f"Bearer {self.token}"},
            auth=self.ngrok_auth,
            data={"search": query, "output_mode": "json"},
            timeout=30,
            verify=self.verify,
        )
        response.raise_for_status()
        rows = []
        for line in response.text.splitlines():
            if line.strip():
                import json
                item = json.loads(line)
                if "result" in item:
                    rows.append(item["result"])
        return rows
