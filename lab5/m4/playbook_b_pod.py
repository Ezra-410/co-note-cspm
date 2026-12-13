import base64, json, os, ssl, time, urllib.error, urllib.request, boto3
from botocore.signers import RequestSigner
from datetime import datetime, timezone

eks = boto3.client("eks")

CLUSTER_NAME = os.environ.get("CLUSTER_NAME", "conote-eks")
ALLOWED_NS = {"conote"}
PROTECTED_LABELS = {"conote.io/protected": "true"}

def get_eks_token(cluster_name):
    session = boto3.session.Session()
    client = session.client("sts")
    service_id = client.meta.service_model.service_id
    signer = RequestSigner(service_id, session.region_name, "sts", "v4", session.get_credentials(), session.events)
    params = {
        "method": "GET",
        "url": f"https://sts.{session.region_name}.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15",
        "body": {},
        "headers": {"x-k8s-aws-id": cluster_name},
        "context": {},
    }
    signed_url = signer.generate_presigned_url(params, region_name=session.region_name, expires_in=60, operation_name="")
    return "k8s-aws-v1." + base64.urlsafe_b64encode(signed_url.encode("utf-8")).rstrip(b"=").decode("utf-8")

def k8s_req(endpoint, ca_b64, token, method, path, body=None, content_type="application/json"):
    ctx = ssl.create_default_context(cadata=base64.b64decode(ca_b64).decode())
    headers = {"Authorization": f"Bearer {token}", "Content-Type": content_type}
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"{endpoint}{path}", data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
        return resp.status, json.loads(resp.read().decode())

def handler(event, context):
    t0 = time.time()
    dry_run = os.environ.get("DRY_RUN", "false").lower() == "true"
    detail = event.get("detail", {})
    fields = detail.get("output_fields", {})
    ns = fields.get("k8s.ns.name")
    pod = fields.get("k8s.pod.name")
    rule = detail.get("rule", "unknown")

    if ns not in ALLOWED_NS or not pod:
        log = {"playbook": "B-isolate-pod", "status": "ignored", "ns": ns, "pod": pod, "reason": "outside allowed namespace"}
        print(json.dumps(log))
        return log

    cluster = eks.describe_cluster(name=CLUSTER_NAME)["cluster"]
    ep = cluster["endpoint"]
    ca = cluster["certificateAuthority"]["data"]
    tok = get_eks_token(CLUSTER_NAME)

    _, pod_obj = k8s_req(ep, ca, tok, "GET", f"/api/v1/namespaces/{ns}/pods/{pod}")
    labels = pod_obj.get("metadata", {}).get("labels", {})

    for k, v in PROTECTED_LABELS.items():
        if labels.get(k) == v:
            log = {"playbook": "B-isolate-pod", "status": "skipped_protected", "ns": ns, "pod": pod, "tag": f"{k}={v}"}
            print(json.dumps(log))
            return log

    if labels.get("conote.io/quarantined") == "true":
        log = {"playbook": "B-isolate-pod", "status": "already_quarantined", "ns": ns, "pod": pod}
        print(json.dumps(log))
        return log

    if dry_run:
        log = {"playbook": "B-isolate-pod", "status": "dry_run", "ns": ns, "pod": pod, "rule": rule}
        print(json.dumps(log))
        return log

    netpol = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "conote-quarantine-deny-all", "namespace": ns},
        "spec": {
            "podSelector": {"matchLabels": {"conote.io/quarantined": "true"}},
            "policyTypes": ["Ingress", "Egress"],
        },
    }
    try:
        k8s_req(ep, ca, tok, "POST", f"/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies", netpol)
    except urllib.error.HTTPError as e:
        if e.code != 409:
            raise

    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    patch = {
        "metadata": {
            "labels": {
                "conote.io/quarantined": "true",
                "conote.io/quarantined-at": ts,
                "app": None,
            }
        }
    }
    _, updated = k8s_req(
        ep, ca, tok, "PATCH", f"/api/v1/namespaces/{ns}/pods/{pod}",
        patch, content_type="application/merge-patch+json"
    )
    new_labels = updated.get("metadata", {}).get("labels", {})
    verified = new_labels.get("conote.io/quarantined") == "true" and "app" not in new_labels

    log = {
        "playbook": "B-isolate-pod",
        "status": "remediated" if verified else "verification_failed",
        "ns": ns,
        "pod": pod,
        "trigger_rule": rule,
        "evidence_preserved": True,
        "verified_quarantined": verified,
        "duration_ms": round((time.time() - t0) * 1000, 1),
        "rollback_hint": f"After forensics: kubectl delete pod {pod} -n {ns} (Deployment recreates clean replica)",
    }
    print(json.dumps(log))
    return log
