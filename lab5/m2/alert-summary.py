import json, sys, collections
rules = collections.Counter(); orig = collections.Counter()
for line in open(sys.argv[1], errors="ignore"):
    line = line.strip()
    if not line.startswith("{"): continue
    try: e = json.loads(line)
    except Exception: continue
    r = e.get("rule", ""); f = e.get("output_fields") or {}
    if "Baseline" in r: continue
    rules[(e.get("priority"), r)] += 1
    if "ORIGINAL" in r:
        orig[(f.get("k8s.ns.name"), f.get("k8s.pod.name"), f.get("proc.cmdline"))] += 1
print("Alerts per rule (all namespaces, Falco default rules included):")
if not rules: print("  (none)")
for (p, r), c in rules.most_common(): print(f"  {c:5}  [{p}] {r}")
if orig:
    print("\nWhere the ORIGINAL colleague rule fired (namespace | pod | command):")
    for k, c in orig.most_common(15): print(f"  {c:5}  " + " | ".join(map(str, k)))
