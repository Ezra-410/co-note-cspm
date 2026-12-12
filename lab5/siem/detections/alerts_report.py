#!/usr/bin/env python3
"""Lists Security alerts of the last N hours with detection delay (event -> alert). Usage: alerts_report.py [hours]"""
import json, os, sys, base64, urllib.request
from datetime import datetime
env = dict(l.strip().split("=", 1) for l in open(os.path.join(os.path.dirname(__file__), "..", ".env")) if "=" in l)
H = sys.argv[1] if len(sys.argv) > 1 else "2"
AUTH = "Basic " + base64.b64encode(f"elastic:{env['ELASTIC_PASSWORD']}".encode()).decode()
body = {"size": 200, "sort": [{"@timestamp": "asc"}], "query": {"range": {"@timestamp": {"gte": f"now-{H}h"}}}}
req = urllib.request.Request("http://localhost:5601/api/detection_engine/signals/search", data=json.dumps(body).encode(), method="POST",
      headers={"Authorization": AUTH, "kbn-xsrf": "true", "Content-Type": "application/json", "elastic-api-version": "2023-10-31"})
hits = json.load(urllib.request.urlopen(req)).get("hits", {}).get("hits", [])
ts = lambda s: datetime.fromisoformat(s.replace("Z", "+00:00"))
seen = {}
print(f"{'alert time (UTC)':20} {'sev':8} {'delay':>7}  rule  |  key fields")
for h in hits:
    s = h["_source"]; rule = s.get("kibana.alert.rule.name"); sev = s.get("kibana.alert.severity")
    orig = s.get("kibana.alert.original_time") or s.get("@timestamp"); at = s.get("@timestamp")
    delay = f"{(ts(at) - ts(orig)).total_seconds()/60:.1f}m" if orig and at else "-"
    k = (rule, s.get("source", {}).get("ip") if isinstance(s.get("source"), dict) else s.get("source.ip"))
    seen[rule] = seen.get(rule, 0) + 1
    if seen[rule] > 3: continue
    info = " ".join(str(x) for x in [s.get("event.action") or (s.get("event") or {}).get("action"), s.get("source.ip") or (s.get("source") or {}).get("ip"),
           s.get("kubernetes.pod") or (s.get("kubernetes") or {}).get("pod"), s.get("user.name") or (s.get("user") or {}).get("name")] if x)
    print(f"{at[:19]:20} {str(sev):8} {delay:>7}  {rule}  |  {info[:110]}")
print("\nAlerts per rule:"); [print(f"  {c:4}  {r}") for r, c in sorted(seen.items(), key=lambda x: -x[1])]
