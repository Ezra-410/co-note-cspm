#!/bin/bash
# Benign test events for detections D1-D9 (lab only). Prints T0 times for the latency table.
cd "$(dirname "$0")/.."; mkdir -p ~/co-note-cspm/lab5/evidence/m3
LOG=~/co-note-cspm/lab5/evidence/m3/detection-tests-$(date -u +%H%M).log
t(){ echo "[$(date -u +%H:%M:%S)Z] $*" | tee -a $LOG; }
VPC=vpc-0fc49d91d5b4e2277
NODEIP=$(kubectl get nodes -o jsonpath='{.items[0].status.addresses[?(@.type=="ExternalIP")].address}')
MYIP=$(curl -s https://checkip.amazonaws.com)
t "my public IP=$MYIP  node public IP=$NODEIP"

t "D6/D7 step 1: 25 connection probes to node port 22 (rejected by the security group)"
for i in $(seq 1 25); do timeout 2 bash -c "</dev/tcp/$NODEIP/22" 2>/dev/null; done

t "D1 Practical Challenge 3: temporary SG, open tcp/22 to 0.0.0.0/0, then revoke + delete"
SG=$(aws ec2 create-security-group --group-name conote-lab5-c3-test --description "Lab5 PC3 test - not attached" --vpc-id $VPC --query GroupId --output text)
aws ec2 authorize-security-group-ingress --group-id $SG --protocol tcp --port 22 --cidr 0.0.0.0/0 >/dev/null && t "  opened 22/0.0.0.0/0 on $SG"
sleep 5; aws ec2 revoke-security-group-ingress --group-id $SG --protocol tcp --port 22 --cidr 0.0.0.0/0 >/dev/null && t "  revoked"
aws ec2 delete-security-group --group-id $SG && t "  deleted $SG"

t "D2: attempt to delete a (non-existent) log group - logged by CloudTrail even though it fails"
aws logs delete-log-group --log-group-name /conote/lab5-tamper-test 2>&1 | tail -1

t "D7 step 2: API call from the same IP (CloudTrail)"; aws ec2 describe-security-groups --max-items 1 >/dev/null
t "D3 + D5 + D8: kubectl exec with a shell into the Co-note app (Falco R1 Warning)"
kubectl exec -n conote deploy/conote-app -c conote -- sh -c 'echo lab5-detection-test' 
t "D4: read a secret's metadata (value not printed)"; kubectl get secret conote-db -n conote -o name
t "D9: harmless annotation on the Falco DaemonSet, then removed"
kubectl annotate ds falco -n falco lab5-test=tamper-sim --overwrite >/dev/null && kubectl annotate ds falco -n falco lab5-test- >/dev/null && t "  done"
t "ALL TESTS SENT. Wait ~15 min (CloudTrail ~7 min, flow logs ~11 min) then: python3 detections/alerts_report.py 1"
echo "log saved: $LOG"
