# Co-note Incident Response Runbook (CYB 319 Lab 05 — Milestone 5)
- **Authorization & Scope:** Authorized solely within lab AWS account `093397426920` (`eu-west-1`, cluster `conote-eks`, namespace `conote`) using benign commands.
- **Roles:** Automated First Responder (EventBridge + Lambdas A/B/C) -> Incident Commander (Student / Security Engineer) -> Service Owner (approves T4 restoration).
- **Severity Matrix:** SEV-1 Critical (confirmed container breach / public admin port / credential compromise -> auto-contain immediately) | SEV-2 High (blocked sensitive file read / RBAC probe -> isolate & investigate) | SEV-3 Medium (single kubectl exec -> ticket & review).
- **Evidence Preservation:** Never delete a quarantined pod before capturing `kubectl logs`, pod YAML/labels, and `/tmp` forensic artifacts. Immutable CloudTrail logs are locked in S3 `conote-audit-archive-093397426920` (Object Lock GOVERNANCE).
- **Recovery Authorization:** Service restoration (`T4`) requires verifying zero active unauthorized rules/sessions, deleting the quarantined pod, and confirming healthy replicas from hardened Deployment `conote-app`.
