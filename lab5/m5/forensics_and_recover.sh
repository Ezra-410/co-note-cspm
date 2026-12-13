#!/bin/bash
set -euo pipefail
SG_SIM=$(cat /tmp/m5_sim_sg.txt)
T0_EPOCH=$(cat /tmp/m5_t0.txt)

echo "=== 1. FORENSIC EVIDENCE CAPTURE FROM QUARANTINED POD (BEFORE DELETION) ==="
mkdir -p ~/co-note-cspm/lab5/evidence/m5
kubectl get pod conote-sim-victim -n conote -o yaml > ~/co-note-cspm/lab5/evidence/m5/quarantined-pod.yaml
echo "Preserved /tmp/c2_beacon.log content:"
kubectl exec -n conote conote-sim-victim -- cat /tmp/c2_beacon.log
echo "Preserved /proc process table inside quarantined pod:"
kubectl exec -n conote conote-sim-victim -- python3 -c '
import glob
for p in sorted(glob.glob("/proc/[0-9]*/cmdline")):
    try:
        cmd = open(p, "rb").read().replace(b"\x00", b" ").decode().strip()
        if cmd: print("  PID " + p.split(chr(47))[2] + ": " + cmd)
    except Exception: pass
'

echo ""
echo "=== 2. RECONSTRUCT T1 (FALCO) & T2 (SIEM) TIMESTAMPS ==="
cd ~/co-note-cspm/lab5/siem && set -a; . ./.env; set +a
ES_URL="http://localhost:9200"
if ! curl -s -u "elastic:$ELASTIC_PASSWORD" "$ES_URL" >/dev/null; then
  ES_URL="https://localhost:9200"
fi
if ! curl -sk -u "elastic:$ELASTIC_PASSWORD" "$ES_URL" >/dev/null; then
  echo "Starting local Elastic SIEM stack..."
  docker compose up -d
  sleep 25
fi

curl -sk -u "elastic:$ELASTIC_PASSWORD" -H 'Content-Type: application/json' \
  "$ES_URL/conote-*/_search?size=10&sort=@timestamp:asc" \
  -d '{"query":{"bool":{"filter":[{"range":{"@timestamp":{"gte":"2026-12-13T00:53:50Z"}}}],"should":[{"match":{"kubernetes.pod":"conote-sim-victim"}},{"match":{"event.action":"AuthorizeSecurityGroupIngress"}},{"match":{"event.action":"RevokeSecurityGroupIngress"}}],"minimum_should_match":1}}}' \
  | python3 - << 'PY'
import sys, json
raw = sys.stdin.read().strip()
data = json.loads(raw) if raw else {}
hits = data.get("hits", {}).get("hits", [])
print(f"Correlated SIEM events for M5 simulation: {len(hits)}")
for h in hits:
    s = h["_source"]
    t1 = s.get("@timestamp")
    t2 = s.get("event", {}).get("ingested")
    ds = s.get("event", {}).get("dataset")
    act = s.get("event", {}).get("action")
    print(f"  T1(event)={t1} | T2(ingested)={t2} | ds={ds} | action={act}")
PY

echo ""
echo "=== 3. ERADICATION & IaC RECOVERY (T4) ==="
kubectl delete pod conote-sim-victim -n conote --wait=true
kubectl delete networkpolicy conote-quarantine-deny-all -n conote --ignore-not-found
aws ec2 delete-security-group --group-id "$SG_SIM"
T4_UTC=$(date -u +%Y-%m-%dT%H:%M:%SZ)
T4_SEC=$(( $(date +%s) - T0_EPOCH ))
echo "[T4 - Eradicated & Recovered] $T4_UTC (+${T4_SEC}s from T0)"
kubectl get pods -n conote -o wide
