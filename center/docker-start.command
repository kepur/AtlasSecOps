#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
export PATH="/usr/local/bin:/opt/homebrew/bin:$HOME/.docker/bin:$PATH"
docker info >/dev/null || { echo "Docker 引擎不可用，请检查 Docker Desktop。"; exit 1; }
compose=(docker compose -f compose.yaml -f compose.connected.yaml)
if [[ -s deploy/allow.txt ]] && grep -Eq '^(http|dns|tcp) ' deploy/allow.txt; then
    export ATLAS_CHECKS=1
fi
"${compose[@]}" build web
# Only seed a fresh volume. Neither the password nor the local DB is mounted.
if [[ -f state/atlas.sqlite ]] && command -v python3 >/dev/null; then
    python3 - <<'PY' | "${compose[@]}" run --rm -T --no-deps init python manage.py seed
import json,sqlite3
with sqlite3.connect("file:state/atlas.sqlite?mode=ro",uri=True) as db:
    row=db.execute("SELECT v FROM settings WHERE k='admin'").fetchone()
    print(json.loads(row[0]) if row else "")
PY
fi
"${compose[@]}" run --rm --no-deps init python manage.py ensure
"${compose[@]}" up -d --no-deps --no-build web worker
for _ in {1..45}; do
    if curl -fsS -o /dev/null --max-time 2 http://127.0.0.1:4186/ 2>/dev/null; then
        echo "AtlasSecOps  http://127.0.0.1:4186/"
        exit 0
    fi
    sleep 1
done
"${compose[@]}" ps
echo "工作台未就绪，请查看 docker compose logs --tail 40 web worker"
exit 1
