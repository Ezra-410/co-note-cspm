import base64, gzip, json, os, boto3

eb = boto3.client("events")
TRIGGER_PRIORITIES = {"Critical", "Error", "Emergency", "Alert"}

def handler(event, context):
    raw = gzip.decompress(base64.b64decode(event["awslogs"]["data"]))
    payload = json.loads(raw.decode("utf-8"))
    entries = []
    for log_ev in payload.get("logEvents", []):
        try:
            alert = json.loads(log_ev["message"])
        except Exception:
            continue
        prio = alert.get("priority", "")
        if prio in TRIGGER_PRIORITIES:
            entries.append({
                "Source": "conote.falco",
                "DetailType": "Falco Runtime Alert",
                "Detail": json.dumps(alert),
            })
    if entries:
        eb.put_events(Entries=entries[:10])
    print(json.dumps({"bridge": "falco-to-eventbridge", "forwarded": len(entries)}))
    return {"forwarded": len(entries)}
