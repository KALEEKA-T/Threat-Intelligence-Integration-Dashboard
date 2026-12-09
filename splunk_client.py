import os
import requests

class SplunkClient:
    def __init__(self):
        self.host = os.environ["SPLUNK_HOST"].rstrip("/")
        self.token = os.environ["SPLUNK_TOKEN"]
        self.verify = os.getenv("SPLUNK_VERIFY_SSL", "true").lower() not in ("false", "0", "no")

    def search(self, query):
        url = f"{self.host}/services/search/jobs/export"
        response = requests.post(
            url,
            headers={"Authorization": f"Bearer {self.token}"},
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
