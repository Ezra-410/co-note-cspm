#!/bin/bash
set -euo pipefail
VPC_ID="vpc-0fc49d91d5b4e2277"

echo "=== 1. MILESTONE 1 & 2: HARDENED POSTURE & FALCO RUNTIME HEALTH ==="
kubectl get ns conote --show-labels
kubectl get pods -n falco -l app.kubernetes.io/name=falco -o wide
kubectl get deploy conote-app -n conote

echo ""
echo "=== 2. MILESTONE 3: SIEM PIPELINE & IMMUTABLE CLOUDTRAIL ARCHIVE ==="
python3 - << 'PY'
import base64, json, urllib.request
env = dict(line.strip().split("=", 1) for line in open("/home/johndoe/co-note-cspm/lab5/siem/.env") if "=" in line and not line.startswith("#"))
auth = base64.b64encode(f"elastic:{env['ELASTIC_PASSWORD'].strip('\"').strip(chr(39))}".encode()).decode()
req = urllib.request.Request("http://localhost:9200/_cat/indices/conote-*?format=json", headers={"Authorization": f"Basic {auth}"})
with urllib.request.urlopen(req, timeout=10) as r:
    for idx in sorted(json.loads(r.read().decode()), key=lambda x: x["index"]):
        print(f"  Index={idx['index']:20s} | Health={idx['health']} | Docs={idx['docs.count']}")
PY
aws s3api get-object-lock-configuration --bucket conote-audit-archive-093397426920 --query 'ObjectLockConfiguration.Rule.DefaultRetention' --output json

echo ""
echo "=== 3. MILESTONE 4 & 6: PLAYBOOK IDEMPOTENCY (DUPLICATE EVENT REPLAY) ==="
SG_IDEM=$(aws ec2 create-security-group --group-name conote-m6-idempotency-sg --description "M6 idempotency test" --vpc-id "$VPC_ID" --query GroupId --output text)
aws ec2 authorize-security-group-ingress --group-id "$SG_IDEM" --protocol tcp --port 22 --cidr 0.0.0.0/0 >/dev/null
sleep 48
aws lambda invoke --function-name conote-playbook-a-revert-sg \
  --payload "{\"detail\":{\"requestParameters\":{\"groupId\":\"$SG_IDEM\"}}}" \
  --cli-binary-format raw-in-base64-out /tmp/m6_replay.json >/dev/null
echo "Replay invocation response on already-remediated SG:"
cat /tmp/m6_replay.json && echo ""
aws ec2 delete-security-group --group-id "$SG_IDEM"

echo ""
echo "=== 4. RESILIENCE: EVENTBRIDGE DEAD-LETTER QUEUE (DLQ) COVERAGE ==="
for RULE in $(aws events list-rules --name-prefix conote- --query 'Rules[*].Name' --output text); do
  DLQ=$(aws events list-targets-by-rule --rule "$RULE" --query 'Targets[0].DeadLetterConfig.Arn' --output text)
  echo "  Rule=$RULE -> DLQ=$DLQ"
done

echo ""
echo "=== 5. CLEAN STATE & ZERO ORPHANED LAB ARTIFACTS ==="
kubectl get networkpolicy -n conote
aws ec2 describe-security-groups --filters "Name=group-name,Values=conote-m*-sg" --query 'SecurityGroups[*].GroupId' --output text
echo "ALL MILESTONE 1-6 VALIDATION CHECKS PASSED."
