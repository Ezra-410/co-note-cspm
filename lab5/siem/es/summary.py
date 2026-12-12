import sys, json
r = json.load(sys.stdin)
b = r.get("aggregations", {}).get("ds", {}).get("buckets", [])
if not b:
    print("no data yet - wait a few minutes (CloudTrail ~5-10 min, flow logs ~10-15 min)"); sys.exit()
f = lambda v: "-" if v is None else f"{v/1000:.0f}s"
print(f"{'source':20}{'events':>8}  {'newest event (UTC)':26}{'latency p50':>12}{'p95':>9}{'max':>9}")
for x in b:
    p = x["lat"]["values"]
    newest = str(x["newest"].get("value_as_string"))[:24]
    print(f"{x['key']:20}{x['doc_count']:>8}  {newest:26}{f(p.get('50.0')):>12}{f(p.get('95.0')):>9}{f(x['maxlat']['value']):>9}")
