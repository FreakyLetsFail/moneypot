#!/bin/sh
set -eu
cd "$(dirname "$0")"
if [ ! -x .venv/bin/python ]; then
    "${PYTHON:-python3}" -m venv .venv
fi
if ! .venv/bin/python -c 'import hive.app, uvicorn' 2>/dev/null; then
    .venv/bin/python -m pip install --require-hashes -r hive/requirements.txt
fi
if [ ! -s web/dist/index.html ] || [ "${REBUILD:-0}" = 1 ]; then
    (cd web && npm ci --ignore-scripts && npm run build)
fi
exec .venv/bin/python -m hive.demo
