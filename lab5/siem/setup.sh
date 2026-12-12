#!/bin/bash
# Waits for Elasticsearch, then sets the password Kibana uses to connect
until curl -s -u "elastic:${ELASTIC_PASSWORD}" "http://elasticsearch:9200/_cluster/health?wait_for_status=yellow&timeout=5s" | grep -q cluster_name; do
  echo "waiting for Elasticsearch..."; sleep 5; done
until curl -s -o /dev/null -w '%{http_code}' -X POST -u "elastic:${ELASTIC_PASSWORD}" \
  -H 'Content-Type: application/json' http://elasticsearch:9200/_security/user/kibana_system/_password \
  -d "{\"password\":\"${KIBANA_PASSWORD}\"}" | grep -q 200; do
  echo "setting kibana_system password..."; sleep 5; done
echo "setup done"
