#!/bin/bash
set -eu
cd "$(dirname "$0")"
if [[ -x .venv/bin/python ]]; then
  PYTHON="$PWD/.venv/bin/python"
elif [[ -x /Library/Frameworks/Python.framework/Versions/3.12/bin/python3 ]]; then
  PYTHON=/Library/Frameworks/Python.framework/Versions/3.12/bin/python3
else
  PYTHON=python3
fi
export ATLAS_LIVE=0 ATLAS_CHECKS=0 LOCAL_LOGIN=1 ATLAS_SECURE=0
export ATLAS_INTEL="${ATLAS_INTEL:-1}"
export ATLAS_SITE_CHECKS="${ATLAS_SITE_CHECKS:-1}"
export ATLAS_ALLOW_FILE="$PWD/deploy/allow.txt"
if [[ -f "$ATLAS_ALLOW_FILE" ]] && grep -Eq '^(http|dns|tcp) ' "$ATLAS_ALLOW_FILE"; then
  export ATLAS_CHECKS=1
fi
export PROM_ALLOWED_URLS="${PROM_ALLOWED_URLS:-http://127.0.0.1:9090}"
export ATLAS_STATE="$PWD/state"
"$PYTHON" manage.py ensure
"$PYTHON" worker.py &
worker=$!
trap 'kill "$worker" 2>/dev/null || true' EXIT
echo "AtlasSecOps  http://127.0.0.1:4186  (Ctrl+C 停止)"
"$PYTHON" -m gunicorn --bind 127.0.0.1:4186 --workers 1 --threads 4 app:app
