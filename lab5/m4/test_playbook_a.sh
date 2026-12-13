#!/bin/bash
set -euo pipefail
VPC_ID="vpc-0fc49d91d5b4e2277"

echo "=== 1. POSITIVE TEST: Open TCP 22 to 0.0.0.0/0 on unprotected test SG ==="
SG_OPEN=$(aws ec2 create-security-group --group-name conote-m4-test-open --description "M4 Playbook A positive test" --vpc-id "$VPC_ID" --query GroupId --output text)
echo "Created test SG: $SG_OPEN"
T0=$(date +%s)
aws ec2 authorize-security-group-ingress --group-id "$SG_OPEN" --protocol tcp --port 22 --cidr 0.0.0.0/0
echo "Opened TCP 22 -> 0.0.0.0/0 at $(date -u +%H:%M:%SZ). Waiting for EventBridge + Lambda A..."

for i in $(seq 1 30); do
  COUNT=$(aws ec2 describe-security-groups --group-ids "$SG_OPEN" --query 'length(SecurityGroups[0].IpPermissions)' --output text)
  if [ "$COUNT" = "0" ]; then
    T1=$(date +%s)
    echo "AUTO-REVERTED in $((T1 - T0))s! Remaining rules: $COUNT"
    break
  fi
  sleep 2
done
aws ec2 describe-security-groups --group-ids "$SG_OPEN" --query 'SecurityGroups[0].[GroupId,IpPermissions,Tags]' --output json

echo ""
echo "=== 2. NEGATIVE GUARDRAIL TEST: SG tagged conote:protected=true ==="
SG_PROT=$(aws ec2 create-security-group --group-name conote-m4-test-protected --description "M4 Playbook A guardrail test" --vpc-id "$VPC_ID" --tag-specifications 'ResourceType=security-group,Tags=[{Key=conote:protected,Value=true}]' --query GroupId --output text)
aws ec2 authorize-security-group-ingress --group-id "$SG_PROT" --protocol tcp --port 22 --cidr 0.0.0.0/0
sleep 12
PROT_COUNT=$(aws ec2 describe-security-groups --group-ids "$SG_PROT" --query 'length(SecurityGroups[0].IpPermissions)' --output text)
echo "Protected SG $SG_PROT rule count after 12s (must stay 1): $PROT_COUNT"

echo ""
echo "=== 3. Latest Playbook A CloudWatch Audit Logs ==="
aws logs filter-log-events --log-group-name /aws/lambda/conote-playbook-a-revert-sg --start-time $(((T0 - 10) * 1000)) --query 'events[*].message' --output text | grep -E '"playbook":' || true

# Cleanup temporary test SGs
aws ec2 delete-security-group --group-id "$SG_OPEN"
aws ec2 delete-security-group --group-id "$SG_PROT"
echo "Cleaned up temporary test Security Groups."
