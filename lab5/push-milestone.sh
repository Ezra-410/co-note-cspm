#!/bin/bash
# Safely commit + tag + push the Co-note repo at the end of a milestone.
# Usage:  lab5/push-milestone.sh <tag> "<commit message>"
# Example: lab5/push-milestone.sh lab5-m2 "Lab 5 M1+M2: KSPM hardening and Falco runtime detection"
set -uo pipefail
TAG="${1:?usage: push-milestone.sh <tag> \"<message>\"}"; MSG="${2:?commit message missing}"
cd ~/co-note-cspm || exit 1

echo "== 1. Make sure secrets and local files are git-ignored =="
touch .gitignore
for p in '*.tfstate' '*.tfstate.*' '*.tfplan' '*.tfvars' '*.bak' 'registers.bak-*' '.terraform/' \
         '.env' '*.pem' '*kubeconfig*' 'lab5/siem/.env'; do
  grep -qxF "$p" .gitignore || { echo "$p" >> .gitignore; echo "  added to .gitignore: $p"; }
done

echo "== 2. Stage changes =="
git add -A

echo "== 3. Block forbidden files =="
BAD=$(git diff --cached --name-only | grep -E '\.tfstate|\.tfplan$|\.tfvars$|\.bak$|registers\.bak-|(^|/)\.env$|\.pem$|kubeconfig' || true)
if [ -n "$BAD" ]; then echo "BLOCKED - these must never be committed:"; echo "$BAD"; git reset -q; exit 1; fi
echo "  ok"

echo "== 4. Scan added lines for secrets =="
HITS=$(git diff --cached -U0 -- ":!lab5/push-milestone.sh" | grep -E '^\+' | grep -v '\${' | grep -nE 'AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|aws_secret_access_key|SecretAccessKey"?[[:space:]]*[:=][[:space:]]*"?[A-Za-z0-9/+]{30,}|SIEM_AWS_SECRET|ELASTIC_PASSWORD=[0-9a-f]{8}|KIBANA_PASSWORD=[0-9a-f]{8}|ENC_KEY=[0-9a-f]{16}|BEGIN (RSA |OPENSSH |EC )?PRIVATE KEY' || true)
if [ -n "$HITS" ]; then echo "POSSIBLE SECRETS - nothing committed:"; echo "$HITS" | cut -c1-160; git reset -q; exit 1; fi
echo "  ok (note: P@ssw0rd-conote in the INSECURE demo manifest is intentional lab content)"

echo "== 5. Block files over 50 MB (GitHub limit is 100 MB) =="
LARGE=$(git diff --cached --name-only --diff-filter=AM | while read -r f; do [ -f "$f" ] && [ "$(stat -c%s "$f")" -gt 50000000 ] && echo "$f"; done)
if [ -n "$LARGE" ]; then echo "TOO LARGE:"; echo "$LARGE"; git reset -q; exit 1; fi
echo "  ok"

echo "== 6. Review =="
N=$(git diff --cached --name-only | wc -l)
if [ "$N" -eq 0 ]; then echo "Nothing to commit."; exit 0; fi
git diff --cached --stat | tail -40
echo "Branch: $(git branch --show-current)   Remote: $(git remote get-url origin 2>/dev/null || echo NONE)"
read -r -p "Commit and push these $N files with tag $TAG? [y/N] " a
[ "$a" = "y" ] || { git reset -q; echo "Cancelled - nothing committed."; exit 1; }

git commit -q -m "$MSG" && echo "committed: $(git log --oneline -1)"
git tag -a "$TAG" -m "$MSG" 2>/dev/null && echo "tagged $TAG" || echo "tag $TAG already exists - skipped"
git push origin HEAD && git push origin "$TAG" 2>/dev/null
echo "== Done: $(git log --oneline -1) on $(git branch --show-current) =="
