#!/bin/bash
# Starts the Co-note SIEM (Elasticsearch + Kibana). Run from lab5/siem.
set -e
cd "$(dirname "$0")"
if [ ! -f .env ]; then
  cat > .env <<ENV
STACK_VERSION=9.4.3
ELASTIC_PASSWORD=$(openssl rand -hex 12)
KIBANA_PASSWORD=$(openssl rand -hex 12)
ENC_KEY=$(openssl rand -hex 32)
ENV
  echo "created .env (random passwords)"
fi
chmod 600 .env
GI=~/co-note-cspm/.gitignore
grep -qxF 'lab5/siem/.env' "$GI" 2>/dev/null || echo 'lab5/siem/.env' >> "$GI"
. ./.env
if ! docker pull -q docker.elastic.co/elasticsearch/elasticsearch:$STACK_VERSION >/dev/null 2>&1; then
  echo "version $STACK_VERSION not found, falling back to 9.3.6"
  sed -i 's/^STACK_VERSION=.*/STACK_VERSION=9.3.6/' .env
fi
grep STACK_VERSION .env
docker compose config -q && echo "compose file OK"
docker compose up -d
