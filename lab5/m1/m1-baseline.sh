#!/usr/bin/env bash
# CYB 319 Lab 05 - Milestone 1 baseline (BEFORE any change)
# Usage: bash lab5/m1/m1-baseline.sh before     (later: after)
set -u
PHASE=${1:-before}
cd ~/co-note-cspm
OUT=lab5/evidence/m1/$PHASE; mkdir -p $OUT
ECR=093397426920.dkr.ecr.eu-west-1.amazonaws.com
TAG=latest; [ "$PHASE" = after ] && TAG=1.0.1

echo; echo "================ [A] KSPM - workload manifest scan (Trivy) ================"
MAN=lab5/k8s/00-insecure-conote-app.yaml; [ "$PHASE" = after ] && MAN=lab5/k8s/hardened
trivy config --quiet --severity CRITICAL,HIGH,MEDIUM,LOW -f table $MAN | tee $OUT/trivy-manifest.txt | tail -60
trivy config --quiet -f json $MAN > $OUT/trivy-manifest.json 2>/dev/null
python3 - "$OUT/trivy-manifest.json" <<'PY'
import json,sys,collections
d=json.load(open(sys.argv[1])); c=collections.Counter()
for r in d.get("Results",[]):
    for m in r.get("Misconfigurations",[]) or []:
        if m.get("Status")=="FAIL": c[m["Severity"]]+=1
print("TRIVY MANIFEST FAILS:", dict(c), "TOTAL:", sum(c.values()))
PY

echo; echo "================ [B] KSPM - container image scan (Trivy) ================"
trivy image --quiet --image-src docker,remote --severity CRITICAL,HIGH --ignore-unfixed $ECR/conote/app:$TAG 2>/dev/null | tee $OUT/trivy-image.txt | grep -E "Total|^$ECR" | head -8

echo; echo "================ [C] KSPM - kube-bench on every node ================"
kubectl delete job -l app=kube-bench --ignore-not-found >/dev/null
for N in $(kubectl get nodes -o jsonpath='{.items[*].metadata.name}'); do
  S=$(echo $N | cut -d. -f1)
  sed "s/NODE_NAME/$N/; s/NODE_SHORT/$S/" lab5/m1/kube-bench-job.yaml | kubectl apply -f - >/dev/null
  kubectl label job kube-bench-$S app=kube-bench --overwrite >/dev/null
done
kubectl wait --for=condition=complete job -l app=kube-bench --timeout=180s
for J in $(kubectl get jobs -l app=kube-bench -o name); do
  S=${J#job.batch/}; kubectl logs $J > $OUT/$S.txt
  echo "--- $S ---"; grep -E "^\[FAIL\]|^\[WARN\]" $OUT/$S.txt | head -20; grep -A5 "== Summary total ==" $OUT/$S.txt
done

echo; echo "================ [D] KSPM - live cluster scan (Prowler Kubernetes) ================"
./prowler-env/bin/prowler kubernetes --output-formats csv html --output-directory $OUT --output-filename prowler-k8s-$PHASE 2>&1 | grep -A4 "Overview Results"

echo; echo "================ [E] CSPM - AWS account (Prowler, CIS) - takes ~13 min ================"
./prowler-env/bin/prowler aws --mutelist-file prowler/mutelist.yaml --output-formats csv html \
  --output-directory $OUT --output-filename prowler-aws-$PHASE 2>&1 | grep -A4 "Overview Results"

echo; echo "================ [F] Severity summary (unmuted FAIL) ================"
python3 - "$OUT" "$PHASE" <<'PY'
import csv,collections,sys,glob
out,ph=sys.argv[1],sys.argv[2]
for name in ("aws","k8s"):
    f=f"{out}/prowler-{name}-{ph}.csv"
    try: rows=list(csv.DictReader(open(f),delimiter=";"))
    except FileNotFoundError: print(name,"missing"); continue
    fails=[r for r in rows if r["STATUS"]=="FAIL" and r.get("MUTED","False")!="True"]
    sev=collections.Counter(r["SEVERITY"] for r in fails)
    total=len([r for r in rows if r.get("MUTED","False")!="True"]); passed=total-len(fails)
    print(f"PROWLER {name.upper()} {ph}: PASS {passed} | FAIL {len(fails)} | score {100*passed/max(total,1):.1f}% | by severity {dict(sev)}")
    for r in sorted(fails,key=lambda r:["critical","high","medium","low"].index(r["SEVERITY"]) if r["SEVERITY"] in ["critical","high","medium","low"] else 9)[:25]:
        print(f"   {r['SEVERITY']:8} {r['CHECK_ID']:60} {r['RESOURCE_NAME'] or r['RESOURCE_UID']}")
PY
echo; echo "Evidence saved in $OUT"; ls $OUT
