import json, os, time, boto3
from datetime import datetime, timezone

ec2 = boto3.client("ec2")
ADMIN_PORTS = {22, 3389, 5432, 3306, 6379, 27017}
PROTECTED_TAGS = {"conote:protected": "true"}

def is_open_admin_rule(item):
    proto = str(item.get("ipProtocol", ""))
    from_p = item.get("fromPort")
    to_p = item.get("toPort")
    has_world = any(r.get("cidrIp") == "0.0.0.0/0" for r in item.get("ipRanges", {}).get("items", [])) or \
                any(r.get("cidrIpv6") == "::/0" for r in item.get("ipv6Ranges", {}).get("items", []))
    if not has_world:
        return False
    if proto == "-1":
        return True
    if from_p is None or to_p is None:
        return False
    return any(from_p <= p <= to_p for p in ADMIN_PORTS)

def handler(event, context):
    t0 = time.time()
    dry_run = os.environ.get("DRY_RUN", "false").lower() == "true"
    detail = event.get("detail", {})
    req = detail.get("requestParameters", {})
    group_id = req.get("groupId")
    actor = detail.get("userIdentity", {}).get("arn", "unknown")

    if not group_id:
        return {"status": "ignored", "reason": "no groupId"}

    # TODO 1: Filter offending rules exposing admin ports to 0.0.0.0/0 or ::/0
    items = req.get("ipPermissions", {}).get("items", [])
    offending = [i for i in items if is_open_admin_rule(i)]
    if not offending:
        log = {"playbook": "A-revert-sg", "status": "ignored", "group_id": group_id, "reason": "no open admin port"}
        print(json.dumps(log))
        return log

    # TODO 2: Guardrail - check protected tag / allowlist
    sg_resp = ec2.describe_security_groups(GroupIds=[group_id])
    sg = sg_resp["SecurityGroups"][0]
    tags = {t["Key"]: t["Value"] for t in sg.get("Tags", [])}
    for k, v in PROTECTED_TAGS.items():
        if tags.get(k) == v:
            log = {"playbook": "A-revert-sg", "status": "skipped_protected", "group_id": group_id, "actor": actor, "tag": f"{k}={v}"}
            print(json.dumps(log))
            return log

    # TODO 3: Surgically revoke ONLY the offending ingress rules
    revoke_perms = []
    for item in offending:
        perm = {"IpProtocol": item["ipProtocol"]}
        if "fromPort" in item:
            perm["FromPort"] = item["fromPort"]
        if "toPort" in item:
            perm["ToPort"] = item["toPort"]
        v4 = [{"CidrIp": r["cidrIp"]} for r in item.get("ipRanges", {}).get("items", []) if r.get("cidrIp") == "0.0.0.0/0"]
        v6 = [{"CidrIpv6": r["cidrIpv6"]} for r in item.get("ipv6Ranges", {}).get("items", []) if r.get("cidrIpv6") == "::/0"]
        if v4:
            perm["IpRanges"] = v4
        if v6:
            perm["Ipv6Ranges"] = v6
        revoke_perms.append(perm)

    if dry_run:
        log = {"playbook": "A-revert-sg", "status": "dry_run", "group_id": group_id, "would_revoke": revoke_perms}
        print(json.dumps(log))
        return log

    ec2.revoke_security_group_ingress(GroupId=group_id, IpPermissions=revoke_perms)

    # TODO 4: Tag SG with remediation audit trail
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    ec2.create_tags(Resources=[group_id], Tags=[
        {"Key": "conote:last-remediated", "Value": ts},
        {"Key": "conote:remediated-by", "Value": "PlaybookA-RevertSG"},
    ])

    # TODO 5: Verify new state and emit structured audit log (picked up by SIEM)
    after = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]
    still_open = any(
        any(r.get("CidrIp") == "0.0.0.0/0" for r in p.get("IpRanges", []))
        for p in after.get("IpPermissions", [])
        if p.get("FromPort") in ADMIN_PORTS or p.get("IpProtocol") == "-1"
    )
    elapsed_ms = round((time.time() - t0) * 1000, 1)
    log = {
        "playbook": "A-revert-sg",
        "status": "remediated" if not still_open else "verification_failed",
        "group_id": group_id,
        "actor": actor,
        "revoked_rules": revoke_perms,
        "verified_closed": not still_open,
        "duration_ms": elapsed_ms,
        "rollback_hint": f"Re-authorize specific approved CIDR only via IaC (never 0.0.0.0/0) on {group_id}",
    }
    print(json.dumps(log))
    return log
