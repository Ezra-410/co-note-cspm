#!/bin/bash
set -euo pipefail
ACCT="093397426920"
TEST_ROLE="conote-m4-compromised-test"

echo "=== 1. Create temporary test role and issue an active STS session ==="
aws iam create-role --role-name "$TEST_ROLE" \
  --assume-role-policy-document "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"arn:aws:iam::${ACCT}:root\"},\"Action\":\"sts:AssumeRole\"}]}" >/dev/null
aws iam attach-role-policy --role-name "$TEST_ROLE" --policy-arn arn:aws:iam::aws:policy/ReadOnlyAccess
sleep 8

CREDS=$(aws sts assume-role --role-arn "arn:aws:iam::${ACCT}:role/${TEST_ROLE}" --role-session-name stolen-session --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' --output text)
read -r T_AK T_SK T_ST <<< "$CREDS"

echo "Before revocation — STS session call succeeds:"
AWS_ACCESS_KEY_ID="$T_AK" AWS_SECRET_ACCESS_KEY="$T_SK" AWS_SESSION_TOKEN="$T_ST" aws sts get-caller-identity --query Arn --output text

echo ""
echo "=== 2. POSITIVE TEST: Trigger Playbook C via EventBridge ==="
T0=$(date +%s)
aws events put-events --entries "[{\"Source\":\"conote.iam\",\"DetailType\":\"Compromised Role Detected\",\"Detail\":\"{\\\"role_name\\\":\\\"${TEST_ROLE}\\\",\\\"reason\\\":\\\"M4 positive session revocation test\\\"}\"}]" >/dev/null
sleep 6

echo "Inline policy attached by Playbook C:"
aws iam get-role-policy --role-name "$TEST_ROLE" --policy-name ConoteRevokeOldSessions --output json

echo "After revocation — SAME temporary session is now DENIED:"
set +e
AWS_ACCESS_KEY_ID="$T_AK" AWS_SECRET_ACCESS_KEY="$T_SK" AWS_SESSION_TOKEN="$T_ST" aws s3 ls 2>&1 | head -n 2
set -e

echo ""
echo "=== 3. NEGATIVE GUARDRAIL TEST: Target protected role conote-admin ==="
aws events put-events --entries '[{"Source":"conote.iam","DetailType":"Compromised Role Detected","Detail":"{\"role_name\":\"conote-admin\",\"reason\":\"M4 guardrail test\"}"}]' >/dev/null
sleep 6
aws logs filter-log-events --log-group-name /aws/lambda/conote-playbook-c-revoke-sessions --start-time $(((T0 - 10) * 1000)) --query 'events[*].message' --output text | grep -E '"playbook":' || true

echo ""
echo "=== 4. LEAST-PRIVILEGE PROOF: Simulated out-of-scope actions denied ==="
echo -n "Playbook A trying ec2:TerminateInstances -> "
aws iam simulate-principal-policy --policy-source-arn "arn:aws:iam::${ACCT}:role/conote-remediate-sg" --action-names ec2:TerminateInstances --query 'EvaluationResults[0].EvalDecision' --output text
echo -n "Playbook B trying ec2:RevokeSecurityGroupIngress -> "
aws iam simulate-principal-policy --policy-source-arn "arn:aws:iam::${ACCT}:role/conote-remediate-pod" --action-names ec2:RevokeSecurityGroupIngress --query 'EvaluationResults[0].EvalDecision' --output text
echo -n "Playbook C trying iam:PutRolePolicy on conote-admin -> "
aws iam simulate-principal-policy --policy-source-arn "arn:aws:iam::${ACCT}:role/conote-remediate-iam" --action-names iam:PutRolePolicy --resource-arns "arn:aws:iam::${ACCT}:role/conote-admin" --query 'EvaluationResults[0].EvalDecision' --output text

# Cleanup temporary test role
aws iam delete-role-policy --role-name "$TEST_ROLE" --policy-name ConoteRevokeOldSessions
aws iam detach-role-policy --role-name "$TEST_ROLE" --policy-arn arn:aws:iam::aws:policy/ReadOnlyAccess
aws iam delete-role --role-name "$TEST_ROLE"
echo "Cleaned up temporary test role $TEST_ROLE."
