#!/bin/bash
# Shows what the SIEM has received per source, newest event and ingestion latency.
cd "$(dirname "$0")"; set -a; . ./.env; set +a
ES=http://localhost:9200; A=(-u "elastic:$ELASTIC_PASSWORD")
echo "=== [L5-M3-9] Co-note SIEM - data received per log source ==="
curl -s "${A[@]}" "$ES/_cat/indices/conote-*?v&h=index,docs.count,store.size&s=index"
curl -s "${A[@]}" -H 'Content-Type: application/json' "$ES/conote-*/_search" -d '{
  "size": 0, "aggs": { "ds": { "terms": { "field": "event.dataset", "size": 10 },
    "aggs": { "newest": { "max": { "field": "@timestamp" } },
              "lat": { "percentiles": { "field": "event.latency_ms", "percents": [50, 95] } },
              "maxlat": { "max": { "field": "event.latency_ms" } } } } } }' | python3 es/summary.py
echo "--- parse errors (should be 0) ---"
curl -s "${A[@]}" "$ES/conote-*/_count?q=_exists_:error.message"; echo
