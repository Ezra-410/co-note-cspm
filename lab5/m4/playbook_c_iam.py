import json, os, time, boto3
from datetime import datetime, timezone

iam = boto3.client("iam")
PROTECTED_ROLES = {"conote-admin", "conote-falcosidekick", "conote-eks-cluster-role", "conote-eks-node-role"}
POLICY_NAME = "ConoteRevokeOldSessions"

def handler(event, context):
    t0 = time.time()
    dry_run = os.environ.get("DRY_RUN", "false").lower() == "true"
    detail = event.get("detail", {})
    role_name = detail.get("role_name") or detail.get("requestParameters", {}).get("roleName")
    reason = detail.get("reason", "suspected credential compromise")

    if not role_name:
        return {"status": "ignored", "reason": "no role_name"}

    # Guardrail 1: Never revoke protected infrastructure/admin roles
    if role_name in PROTECTED_ROLES or role_name.startswith("AWSServiceRole"):
        log = {"playbook": "C-revoke-sessions", "status": "skipped_protected", "role_name": role_name}
        print(json.dumps(log))
        return log

    # Guardrail 2: Verify role exists and check tag guardrail
    role_obj = iam.get_role(RoleName=role_name)["Role"]
    tags = {t["Key"]: t["Value"] for t in role_obj.get("Tags", [])}
    if tags.get("conote:protected") == "true":
        log = {"playbook": "C-revoke-sessions", "status": "skipped_protected", "role_name": role_name, "tag": "conote:protected=true"}
        print(json.dumps(log))
        return log

    cutoff = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    revoke_doc = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "RevokeSessionsIssuedBeforeIncident",
            "Effect": "Deny",
            "Action": "*",
            "Resource": "*",
            "Condition": {"DateLessThan": {"aws:TokenIssueTime": cutoff}},
        }],
    }

    if dry_run:
        log = {"playbook": "C-revoke-sessions", "status": "dry_run", "role_name": role_name, "cutoff": cutoff}
        print(json.dumps(log))
        return log

    iam.put_role_policy(RoleName=role_name, PolicyName=POLICY_NAME, PolicyDocument=json.dumps(revoke_doc))

    # Verify inline policy attached
    attached = iam.get_role_policy(RoleName=role_name, PolicyName=POLICY_NAME)
    verified = POLICY_NAME == attached.get("PolicyName")

    log = {
        "playbook": "C-revoke-sessions",
        "status": "remediated" if verified else "verification_failed",
        "role_name": role_name,
        "policy_name": POLICY_NAME,
        "revoked_before": cutoff,
        "reason": reason,
        "verified_attached": verified,
        "duration_ms": round((time.time() - t0) * 1000, 1),
        "rollback_hint": f"aws iam delete-role-policy --role-name {role_name} --policy-name {POLICY_NAME}",
    }
    print(json.dumps(log))
    return log
