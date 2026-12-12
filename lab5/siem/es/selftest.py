import sys, json
r = json.load(sys.stdin)
if "docs" not in r:
    print(r); sys.exit(1)
for i, d in enumerate(r["docs"], 1):
    s = ((d or {}).get("doc") or {}).get("_source")
    if not s:
        print(f"  sample {i}: DROPPED (noise filter)"); continue
    e = s.get("event", {})
    user = str(s.get("user", {}).get("name"))[-30:]
    print(f"  sample {i}: {str(e.get('dataset')):18} action={e.get('action')}  ts={s.get('@timestamp')}"
          f"  src={s.get('source', {}).get('ip')}  user={user}  k8s={s.get('kubernetes')}  err={s.get('error')}")
