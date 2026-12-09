"""Regenerate the clearly synthetic demonstration dataset."""
from pathlib import Path
import json

DATA = Path(__file__).resolve().parent / "data"
DATA.mkdir(exist_ok=True)

indicators = [
    {"indicator":"198.51.100.24","type":"IPv4","source":"Synthetic lab feed","confidence":"High","severity":"High","description":"Reserved documentation address used as a demo IOC"},
    {"indicator":"203.0.113.17","type":"IPv4","source":"Synthetic lab feed","confidence":"Medium","severity":"Medium","description":"Reserved documentation address used as a demo IOC"},
    {"indicator":"192.0.2.44","type":"IPv4","source":"Synthetic lab feed","confidence":"High","severity":"High","description":"Reserved documentation address used as a demo IOC"},
    {"indicator":"malware-demo.example","type":"Domain","source":"Synthetic lab feed","confidence":"Medium","severity":"Medium","description":"Reserved example domain used as a demo IOC"},
    {"indicator":"c2-demo.example","type":"Domain","source":"Synthetic lab feed","confidence":"High","severity":"High","description":"Reserved example domain used as a demo IOC"}
]
events = [
    {"timestamp":"2026-12-01T09:02:11Z","source_ip":"198.51.100.24","event_type":"Failed login","action":"Denied","severity":"High","user":"analyst-demo","details":"Repeated authentication failure (synthetic)"},
    {"timestamp":"2026-12-01T09:03:14Z","source_ip":"198.51.100.24","event_type":"Failed login","action":"Denied","severity":"High","user":"analyst-demo","details":"Repeated authentication failure (synthetic)"},
    {"timestamp":"2026-12-01T09:04:20Z","source_ip":"198.51.100.24","event_type":"Failed login","action":"Denied","severity":"High","user":"analyst-demo","details":"Repeated authentication failure (synthetic)"},
    {"timestamp":"2026-12-01T09:08:10Z","source_ip":"203.0.113.17","event_type":"Allowed connection","action":"Allowed","severity":"Low","user":"service-demo","details":"Permitted lab connection (synthetic)"},
    {"timestamp":"2026-12-01T09:12:43Z","source_ip":"192.0.2.44","event_type":"Denied connection","action":"Denied","severity":"Medium","user":"unknown-demo","details":"Connection denied by lab policy (synthetic)"},
    {"timestamp":"2026-12-01T09:15:02Z","source_ip":"203.0.113.17","event_type":"Allowed connection","action":"Allowed","severity":"Low","user":"service-demo","details":"Permitted lab connection (synthetic)"}
]
techniques = [
    {"id":"T1110","name":"Brute Force","tactic":"Credential Access","description":"Repeated authentication failures can be investigated against this technique."},
    {"id":"T1078","name":"Valid Accounts","tactic":"Initial Access / Persistence","description":"Review suspicious use of valid account credentials."},
    {"id":"T1046","name":"Network Service Discovery","tactic":"Discovery","description":"Review unexpected service discovery activity."},
    {"id":"T1133","name":"External Remote Services","tactic":"Persistence","description":"Review remote access service exposure and use."}
]
for name, rows in [("threat_intel.jsonl",indicators),("security_events.jsonl",events),("attack_techniques.jsonl",techniques)]:
    with (DATA/name).open("w",encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row)+"\n")
print("Wrote synthetic demo data to", DATA)
