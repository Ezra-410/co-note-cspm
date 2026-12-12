#!/usr/bin/env python3
"""Creates the Co-note SIEM detections, routing connectors and source-health rules in Kibana.
Safe to re-run (updates existing rules). Usage: python3 detections/create_detections.py"""
import json, os, urllib.request, urllib.error, base64

env = dict(l.strip().split("=", 1) for l in open(os.path.join(os.path.dirname(__file__), "..", ".env")) if "=" in l and not l.startswith("#"))
KB = "http://localhost:5601"
AUTH = "Basic " + base64.b64encode(f"elastic:{env['ELASTIC_PASSWORD']}".encode()).decode()

def call(method, path, body=None):
    req = urllib.request.Request(KB + path, method=method, data=json.dumps(body).encode() if body is not None else None,
        headers={"Authorization": AUTH, "kbn-xsrf": "true", "Content-Type": "application/json", "elastic-api-version": "2023-10-31"})
    try:
        with urllib.request.urlopen(req) as r: return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e: return e.code, json.loads(e.read() or b"{}")

# ---------- 1. Alert routing connectors (Basic licence: Index connector) ----------
ROUTES = {"page": "siem-route-page", "ticket": "siem-route-ticket"}
conn = {}
existing = {c["name"]: c["id"] for c in call("GET", "/api/actions/connectors")[1]}
for route, index in ROUTES.items():
    name = f"Co-note route: {route.upper()}"
    if name in existing: conn[route] = existing[name]
    else:
        st, r = call("POST", "/api/actions/connector", {"name": name, "connector_type_id": ".index", "config": {"index": index, "refresh": True}})
        conn[route] = r.get("id"); print(f"connector {name}: {st} {r.get('message','')}")
print("routing connectors:", conn)

def action(route):
    if route not in conn: return []      # LOG ONLY = no action, alert stays in the Security alerts index
    return [{"group": "default", "id": conn[route], "action_type_id": ".index",
             "params": {"documents": [{"@timestamp": "{{date}}", "route": route, "rule": "{{context.rule.name}}",
                                       "severity": "{{context.rule.severity}}", "alerts": "{{state.signals_count}}"}]},
             "frequency": {"summary": True, "notifyWhen": "onActiveAlert", "throttle": None}}]

def mitre(tactic_id, tactic, tech_id, tech):
    return [{"framework": "MITRE ATT&CK",
             "tactic": {"id": tactic_id, "name": tactic, "reference": f"https://attack.mitre.org/tactics/{tactic_id}/"},
             "technique": [{"id": tech_id, "name": tech, "reference": f"https://attack.mitre.org/techniques/{tech_id.replace('.', '/')}/"}]}]

RISK = {"critical": 95, "high": 73, "medium": 47, "low": 21}
ROUTE_OF = {"critical": "page", "high": "page", "medium": "ticket", "low": "log"}

# ---------- 2. Detection rules ----------
RULES = [
 dict(rule_id="conote-d1-sg-open-admin-port", name="D1 Security group opened to the internet on an admin port",
      type="query", language="kuery", severity="critical", interval="5m", from_="now-20m",
      query='event.dataset:"conote.cloudtrail" and event.action:("AuthorizeSecurityGroupIngress" or "ModifySecurityGroupRules") and '
            '(ct.requestParameters.ipPermissions.items.ipRanges.items.cidrIp:"0.0.0.0/0" or ct.requestParameters.ipPermissions.items.ipv6Ranges.items.cidrIpv6:"::/0") and '
            'ct.requestParameters.ipPermissions.items.fromPort:(22 or 3389 or 5432 or 3306)',
      threat=mitre("TA0005", "Defense Evasion", "T1562.007", "Impair Defenses: Disable or Modify Cloud Firewall"),
      note="Practical Challenge 3. Auto: Milestone 4 Playbook A reverts the rule. Manual: investigate the identity, rotate its credentials."),
 dict(rule_id="conote-d2-audit-tampering", name="D2 Audit logging tampering attempt",
      type="query", language="kuery", severity="critical", interval="5m", from_="now-20m",
      query='event.dataset:"conote.cloudtrail" and event.action:("StopLogging" or "DeleteTrail" or "UpdateTrail" or "PutEventSelectors" or "DeleteLogGroup" or "DeleteLogStream" or "DeleteFlowLogs" or "PutRetentionPolicy" or "DeleteBucketPolicy")',
      threat=mitre("TA0005", "Defense Evasion", "T1562.008", "Impair Defenses: Disable or Modify Cloud Logs"),
      note="Even failed attempts alert. Manual: confirm trail/log groups intact (archive is object-locked), revoke the actor's sessions (Playbook C)."),
 dict(rule_id="conote-d3-k8s-exec", name="D3 kubectl exec into a Co-note pod",
      type="query", language="kuery", severity="medium", interval="5m", from_="now-10m",
      query='event.dataset:"conote.k8saudit" and kubernetes.subresource:"exec" and kubernetes.namespace:"conote"',
      threat=mitre("TA0002", "Execution", "T1609", "Container Administration Command"),
      note="Ticket: confirm the operator and change request; exec into production should be rare."),
 dict(rule_id="conote-d4-secret-or-rbac", name="D4 Secret read or RBAC change by a non-system identity",
      type="query", language="kuery", severity="high", interval="5m", from_="now-10m",
      query='event.dataset:"conote.k8saudit" and not user.name:system\\:* and not user.name:eks\\:* and '
            '((kubernetes.resource:"secrets" and event.action:("get" or "list")) or '
            '(kubernetes.resource:("rolebindings" or "clusterrolebindings" or "roles" or "clusterroles") and event.action:("create" or "update" or "patch" or "delete")))',
      threat=mitre("TA0006", "Credential Access", "T1552.007", "Unsecured Credentials: Container API"),
      note="Page: verify who read the secret / changed RBAC; rotate conote-db if unexpected."),
 dict(rule_id="conote-d5-falco-runtime", name="D5 Falco runtime alert (Warning or higher) in Co-note",
      type="query", language="kuery", severity="high", interval="5m", from_="now-10m",
      query='event.dataset:"conote.falco" and event.severity_name:("Emergency" or "Alert" or "Critical" or "Error" or "Warning") and kubernetes.namespace:"conote"',
      threat=mitre("TA0002", "Execution", "T1059", "Command and Scripting Interpreter"),
      note="Auto: Milestone 4 Playbook B isolates the pod (evidence kept). Manual: forensics on the isolated pod."),
 dict(rule_id="conote-d6-network-scan", name="D6 Burst of rejected connections from one source (scan)",
      type="threshold", language="kuery", severity="low", interval="5m", from_="now-30m",
      query='event.dataset:"conote.vpcflow" and event.action:"REJECT"', threshold={"field": ["source.ip"], "value": 20},
      threat=mitre("TA0043", "Reconnaissance", "T1595.001", "Active Scanning: Scanning IP Blocks"),
      note="Log only: internet background noise; used as context by D7."),
 dict(rule_id="conote-d7-xlayer-scan-then-api", name="D7 CROSS-LAYER: rejected network probes then cloud/K8s API activity from the same IP",
      type="eql", language="eql", severity="high", interval="5m", from_="now-60m",
      query='sequence by source.ip with maxspan=30m '
            '[any where event.dataset == "conote.vpcflow" and event.action == "REJECT"] '
            '[any where event.dataset in ("conote.cloudtrail", "conote.k8saudit") and user.name != "arn:aws:iam::093397426920:user/conote-siem-reader"]',
      threat=mitre("TA0001", "Initial Access", "T1078.004", "Valid Accounts: Cloud Accounts"),
      note="Network layer (VPC flow) + identity layer (CloudTrail/EKS audit). Page: the same address that probed us now uses valid credentials."),
 dict(rule_id="conote-d8-xlayer-exec-then-falco", name="D8 CROSS-LAYER: kubectl exec followed by a Falco alert in the same pod",
      type="eql", language="eql", severity="high", interval="5m", from_="now-15m",
      query='sequence by kubernetes.pod with maxspan=5m '
            '[any where event.dataset == "conote.k8saudit" and kubernetes.subresource == "exec"] '
            '[any where event.dataset == "conote.falco"]',
      threat=mitre("TA0002", "Execution", "T1609", "Container Administration Command"),
      note="Kubernetes control plane (who ran exec) + runtime (what ran inside). Page; auto Playbook B."),
 dict(rule_id="conote-d9-falco-tampering", name="D9 Falco sensor tampering (DaemonSet/ConfigMap change in falco namespace)",
      type="query", language="kuery", severity="high", interval="5m", from_="now-10m",
      query='event.dataset:"conote.k8saudit" and kubernetes.namespace:"falco" and kubernetes.resource:("daemonsets" or "configmaps" or "deployments") and event.action:("update" or "patch" or "delete") and not user.name:system\\:*',
      threat=mitre("TA0005", "Defense Evasion", "T1562.001", "Impair Defenses: Disable or Modify Tools"),
      note="Detects an attacker blinding the runtime sensor. Page."),
]

for r in RULES:
    body = {"rule_id": r["rule_id"], "name": r["name"], "description": r["name"] + ". " + r["note"], "type": r["type"],
            "language": r["language"], "query": r["query"], "index": ["conote-*"], "severity": r["severity"],
            "risk_score": RISK[r["severity"]], "interval": r["interval"], "from": r["from_"], "enabled": True,
            "tags": ["conote", "lab5", f"route:{ROUTE_OF[r['severity']]}"], "threat": r["threat"], "note": r["note"],
            "actions": action(ROUTE_OF[r["severity"]])}
    if "threshold" in r: body["threshold"] = r["threshold"]
    if r["type"] == "eql": body["event_category_override"] = "event.dataset"
    st, res = call("POST", "/api/detection_engine/rules", body)
    if st == 409: st, res = call("PUT", "/api/detection_engine/rules", body)
    print(f"{st}  {r['severity']:8} {ROUTE_OF[r['severity']]:6} {r['name']}  {res.get('message','')}")

# ---------- 3. Source-health rules (last row of the use-case table) ----------
for src in ["cloudtrail", "k8saudit", "vpcflow"]:
    rid = f"conote-health-{src}"
    call("DELETE", f"/api/alerting/rule/{rid}")
    body = {"name": f"D10 Log source silent > 30 min: {src}", "rule_type_id": ".es-query", "consumer": "stackAlerts",
            "schedule": {"interval": "5m"}, "tags": ["conote", "lab5", "source-health", "route:page"],
            "params": {"searchType": "esQuery", "esQuery": json.dumps({"query": {"match_all": {}}}), "index": [f"conote-{src}"],
                       "timeField": "@timestamp", "threshold": [1], "thresholdComparator": "<", "size": 0,
                       "timeWindowSize": 30, "timeWindowUnit": "m", "excludeHitsFromPreviousRun": False,
                       "aggType": "count", "groupBy": "all"},
            "actions": [{"group": "query matched", "id": conn["page"],
                         "params": {"documents": [{"@timestamp": "{{date}}", "route": "page", "rule": "{{rule.name}}", "severity": "high"}]},
                         "frequency": {"summary": False, "notify_when": "onActionGroupChange", "throttle": None}}]}
    st, res = call("POST", f"/api/alerting/rule/{rid}", body)
    print(f"{st}  high     page   {body['name']}  {res.get('message','')}")
