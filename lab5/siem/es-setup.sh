#!/bin/bash
# One-time Elasticsearch/Kibana setup for the Co-note SIEM. Safe to re-run.
cd "$(dirname "$0")"
grep -q '^FILEBEAT_PASSWORD=' .env || echo "FILEBEAT_PASSWORD=$(openssl rand -hex 12)" >> .env
set -a; . ./.env; set +a
ES=http://localhost:9200; KB=http://localhost:5601; A=(-u "elastic:$ELASTIC_PASSWORD")
J=(-H 'Content-Type: application/json')

echo "=== [L5-M3-8] SIEM ingestion design loaded ==="
echo -n "1. ingest pipeline conote-ingest : "; curl -s "${A[@]}" "${J[@]}" -X PUT $ES/_ingest/pipeline/conote-ingest --data-binary @es/pipeline-conote-ingest.json; echo
echo -n "2. index template conote-logs    : "; curl -s "${A[@]}" "${J[@]}" -X PUT $ES/_index_template/conote-logs --data-binary @es/template-conote-logs.json; echo
echo -n "3. role conote_writer (write-only): "; curl -s "${A[@]}" "${J[@]}" -X PUT $ES/_security/role/conote_writer -d '{
  "cluster": ["monitor"],
  "indices": [ { "names": ["conote-*"], "privileges": ["create_doc", "create_index", "view_index_metadata", "auto_configure"] } ] }'; echo
echo -n "4. user filebeat_conote           : "; curl -s "${A[@]}" "${J[@]}" -X PUT $ES/_security/user/filebeat_conote \
  -d "{\"password\":\"$FILEBEAT_PASSWORD\",\"roles\":[\"conote_writer\"],\"full_name\":\"Filebeat Co-note shipper\"}"; echo
echo -n "5. Kibana data view conote-*      : "; curl -s "${A[@]}" "${J[@]}" -H 'kbn-xsrf: true' -X POST $KB/api/data_views/data_view \
  -d '{"data_view":{"title":"conote-*","name":"Co-note SIEM","timeFieldName":"@timestamp"},"override":true}' | grep -oE '"title":"[^"]*"|"statusCode":[0-9]+|"message":"[^"]*"' | head -2 | tr '\n' ' '; echo
echo -n "6. Security app reads conote-*    : "; curl -s "${A[@]}" "${J[@]}" -H 'kbn-xsrf: true' -X POST $KB/api/kibana/settings \
  -d '{"changes":{"securitySolution:defaultIndex":["conote-*","logs-*"]}}' | head -c 300; echo

echo; echo "--- pipeline self-test with 5 sample events (account IDs/IPs are examples) ---"
curl -s "${A[@]}" "${J[@]}" -X POST $ES/_ingest/pipeline/conote-ingest/_simulate --data-binary @es/simulate.json | python3 es/selftest.py
