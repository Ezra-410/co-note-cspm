import json, sys, collections
ev = []
for line in open(sys.argv[1], errors="ignore"):
    line = line.strip()
    if not line.startswith("{"): continue
    try: e = json.loads(line)
    except Exception: continue
    if (e.get("output_fields") or {}).get("k8s.ns.name") == "conote": ev.append(e)
print(f"Falco events from namespace 'conote': {len(ev)}")
for r, c in collections.Counter(e["rule"] for e in ev).most_common(): print(f"  {c:6}  {r}")
def show(rule, keys, title, limit=30):
    rows = collections.Counter(tuple(str(e["output_fields"].get(k)) for k in keys)
                               for e in ev if e["rule"] == rule)
    print(f"\n== {title}: {len(rows)} unique behaviours ==")
    print("  count | " + " | ".join(keys))
    for row, c in rows.most_common(limit): print(f"  {c:5} | " + " | ".join(row))
show("Conote Baseline - Process", ["container.name","proc.pname","proc.name","proc.cmdline","user.uid"], "PROCESSES")
show("Conote Baseline - Network", ["container.name","proc.name","evt.type","fd.l4proto","fd.cip","fd.sip","fd.sport"], "NETWORK")
show("Conote Baseline - File", ["container.name","proc.name","fd.name"], "FILES (top 30)")
