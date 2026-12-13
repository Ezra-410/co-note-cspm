#!/bin/bash
set -euo pipefail

echo "=== 1. Launch temporary Co-note test pod with forensic artifact in /tmp ==="
kubectl run falco-quarantine-test -n conote \
  --image=093397426920.dkr.ecr.eu-west-1.amazonaws.com/conote/app:1.0.1 \
  --labels="app=conote-app" \
  --overrides='{"spec":{"serviceAccountName":"conote-app","automountServiceAccountToken":false,"securityContext":{"runAsNonRoot":true,"runAsUser":10001,"runAsGroup":10001,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"conote","image":"093397426920.dkr.ecr.eu-west-1.amazonaws.com/conote/app:1.0.1","command":["sleep","600"],"securityContext":{"allowPrivilegeEscalation":false,"readOnlyRootFilesystem":true,"capabilities":{"drop":["ALL"]}},"volumeMounts":[{"name":"tmp","mountPath":"/tmp"}]}],"volumes":[{"name":"tmp","emptyDir":{"sizeLimit":"16Mi"}}]}}'

kubectl wait --for=condition=Ready pod/falco-quarantine-test -n conote --timeout=60s
kubectl exec -n conote falco-quarantine-test -- sh -c 'echo "forensic-clue-123" > /tmp/attacker-note.txt'

echo "=== 2. POSITIVE TEST: Trigger Critical Falco rule (cat /etc/shadow) ==="
T0=$(date +%s)
kubectl exec -n conote falco-quarantine-test -- cat /etc/shadow 2>&1 || true
echo "Triggered Falco Critical rule at $(date -u +%H:%M:%SZ). Waiting for Falco -> CW -> EventBridge -> Playbook B..."

for i in $(seq 1 30); do
  Q=$(kubectl get pod falco-quarantine-test -n conote -o jsonpath='{.metadata.labels.conote\.io/quarantined}' 2>/dev/null || true)
  if [ "$Q" = "true" ]; then
    T1=$(date +%s)
    echo "AUTO-QUARANTINED in $((T1 - T0))s!"
    break
  fi
  sleep 2
done

echo ""
echo "=== 3. Verify Pod Labels, NetworkPolicy, and Preserved Forensic Evidence ==="
kubectl get pod falco-quarantine-test -n conote --show-labels
kubectl get networkpolicy conote-quarantine-deny-all -n conote -o wide
echo "Forensic file inside quarantined pod (must still exist):"
kubectl exec -n conote falco-quarantine-test -- cat /tmp/attacker-note.txt

echo ""
echo "=== 4. NEGATIVE GUARDRAIL TEST: Protected Pod (conote.io/protected=true) ==="
aws lambda invoke --function-name conote-playbook-b-isolate-pod \
  --payload '{"detail":{"rule":"Test Protected Pod","output_fields":{"k8s.ns.name":"conote","k8s.pod.name":"conote-app-protected"}}}' \
  --cli-binary-format raw-in-base64-out /tmp/pb_neg.json >/dev/null || true

echo "=== 5. Latest Playbook B CloudWatch Audit Logs ==="
aws logs filter-log-events --log-group-name /aws/lambda/conote-playbook-b-isolate-pod --start-time $(((T0 - 10) * 1000)) --query 'events[*].message' --output text | grep -E '"playbook":' || true

# Cleanup test pod and quarantine NetworkPolicy
kubectl delete pod falco-quarantine-test -n conote --wait=false
kubectl delete networkpolicy conote-quarantine-deny-all -n conote --ignore-not-found
echo "Cleaned up test pod and quarantine NetworkPolicy."
