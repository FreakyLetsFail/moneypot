#!/bin/sh
set -eu
cd "$(dirname "$0")"
docker compose version >/dev/null
docker compose build hive
docker compose run --rm --no-deps hive python -m hive.admin
docker compose up -d --wait hive
printf '%s\n' 'Hive läuft lokal auf 127.0.0.1:8421. HTTPS-Reverse-Proxy gemäß README einrichten.'
