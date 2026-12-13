#!/bin/bash
set -euo pipefail
VPC_ID="vpc-0fc49d91d5b4e2277"

echo "=== 0. Spawn expendable Co-note victim pod (keeps conote-app Deployment healthy) ==="
kubectl run conote-sim-victim -n conote \
  --image=093397426920.dkr.ecr.eu-west-1.amazonaws.com/conote/app:1.0.1 \
  --labels="app=conote-app" \
  --overrides='{"spec":{"serviceAccountName":"conote-app","automountServiceAccountToken":false,"securityContext":{"runAsNonRoot":true,"runAsUser":10001,"runAsGroup":10001,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"conote","image":"093397426920.dkr.ecr.eu-west-1.amazonaws.com/conote/app:1.0.1","command":["sleep","900"],"securityContext":{"allowPrivilegeEscalation":false,"readOnlyRootFilesystem":true,"capabilities":{"drop":["ALL"]}},"volumeMounts":[{"name":"tmp","mountPath":"/tmp"}]}],"volumes":[{"name":"tmp","emptyDir":{"sizeLimit":"16Mi"}}]}}'
kubectl wait --for=condition=Ready pod/conote-sim-victim -n conote --timeout=60s

SG_SIM=$(aws ec2 create-security-group --group-name conote-m5-sim-sg --description "M5 incident simulation SG" --vpc-id "$VPC_ID" --query GroupId --output text)

T0_EPOCH=$(date +%s)
T0_UTC=$(date -u +%Y-%m-%dT%H:%M:%SZ)
echo ""
echo "=== [T0 = $T0_UTC] SIMULATED ATTACK CHAIN STARTED ==="

echo "[Step 1 - Initial Access / Execution T1059.004] Shell spawned in Co-note container"
kubectl exec -n conote conote-sim-victim -- sh -c 'echo "sim-payload-dropped" > /tmp/c2_beacon.log && id'

echo "[Step 2 - Discovery T1087 / T1552.007] Attempt Kubernetes API / SA token access"
kubectl exec -n conote conote-sim-victim -- ls /var/run/secrets/kubernetes.io/serviceaccount 2>&1 || true
kubectl get secrets -n conote --as=system:serviceaccount:conote:conote-app 2>&1 || true

echo "[Step 3 - Credential Access T1003.008 / T1552.001] Attempt sensitive file read (/etc/shadow)"
kubectl exec -n conote conote-sim-victim -- cat /etc/shadow 2>&1 || true

echo "[Step 4 - C2 / Exfiltration T1071] Unexpected outbound connection (1.1.1.1:443)"
kubectl exec -n conote conote-sim-victim -- python3 -c 'import socket; s=socket.create_connection(("1.1.1.1",443),2); s.close(); print("outbound-connected")' 2>&1 || true

echo "[Step 5 - Impact / Defense Evasion T1562.007] Open TCP 22 to 0.0.0.0/0 on $SG_SIM"
aws ec2 authorize-security-group-ingress --group-id "$SG_SIM" --protocol tcp --port 22 --cidr 0.0.0.0/0 >/dev/null

echo ""
echo "=== WAITING FOR AUTOMATED CONTAINMENT (T3) ==="
POD_DONE=0
SG_DONE=0
for i in $(seq 1 45); do
  if [ "$POD_DONE" -eq 0 ]; then
    Q=$(kubectl get pod conote-sim-victim -n conote -o jsonpath='{.metadata.labels.conote\.io/quarantined}' 2>/dev/null || true)
    if [ "$Q" = "true" ]; then
      T3_POD=$(date -u +%Y-%m-%dT%H:%M:%SZ)
      T3_POD_SEC=$(( $(date +%s) - T0_EPOCH ))
      POD_DONE=1
      echo "[T3a - Pod Quarantined] $T3_POD (+${T3_POD_SEC}s from T0)"
    fi
  fi
  if [ "$SG_DONE" -eq 0 ]; then
    CNT=$(aws ec2 describe-security-groups --group-ids "$SG_SIM" --query 'length(SecurityGroups[0].IpPermissions)' --output text)
    if [ "$CNT" = "0" ]; then
      T3_SG=$(date -u +%Y-%m-%dT%H:%M:%SZ)
      T3_SG_SEC=$(( $(date +%s) - T0_EPOCH ))
      SG_DONE=1
      echo "[T3b - SG Port 22 Reverted] $T3_SG (+${T3_SG_SEC}s from T0)"
    fi
  fi
  [ "$POD_DONE" -eq 1 ] && [ "$SG_DONE" -eq 1 ] && break
  sleep 2
done

echo ""
echo "=== POST-CONTAINMENT STATE (BEFORE FORENSICS & RECOVERY) ==="
kubectl get pod conote-sim-victim -n conote --show-labels
kubectl get networkpolicy conote-quarantine-deny-all -n conote -o wide
aws ec2 describe-security-groups --group-ids "$SG_SIM" --query 'SecurityGroups[0].[GroupId,IpPermissions,Tags]' --output json
echo "$SG_SIM" > /tmp/m5_sim_sg.txt
echo "$T0_EPOCH" > /tmp/m5_t0.txt
