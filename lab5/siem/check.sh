#!/bin/bash
# Evidence for L5-M3-1. Run from lab5/siem.
cd "$(dirname "$0")"; set -a; . ./.env; set +a
echo "=== [L5-M3-1] Elastic SIEM running in Docker ==="
docker compose ps -a --format 'table {{.Service}}\t{{.Image}}\t{{.Status}}'
curl -s -u elastic:$ELASTIC_PASSWORD http://localhost:9200 | grep -E '"number"|cluster_name|tagline'
curl -s -u elastic:$ELASTIC_PASSWORD http://localhost:5601/api/status \
  | python3 -c "import sys,json;d=json.load(sys.stdin);print('Kibana', d['version']['number'], 'overall:', d['status']['overall']['level'])" \
  || echo "Kibana not ready yet - wait 1 minute and run ./check.sh again"
echo "(password for login: run  grep ELASTIC_PASSWORD .env  - do not put it in screenshots)"
