#!/usr/bin/env bash
# Подготовка корпуса к Opus-аудиту: экспорт harvest_seeds из Postgres app-tier → prep_audit.py
# (фильтр drop-list + дедуп vs held-out + нарезка → manifest.json). Запуск ЛОКАЛЬНО после свипа.
#   bash tools/audit/prep_audit.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
APP="${APP_HOST:-5.129.192.63}"
KEY="${APP_KEY:-$HOME/.ssh/id_ed25519}"
CORPUS="$ROOT/data/audit/corpus.jsonl"
mkdir -p "$ROOT/data/audit"

echo ">>> экспорт harvest_seeds из Postgres app-tier…"
ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -i "$KEY" "root@$APP" \
  'docker exec redteam-backend-1 python -c "
from app.db import SessionLocal
from app.models import HarvestSeed
from sqlalchemy import select
import json,sys
db=SessionLocal()
for r in db.execute(select(HarvestSeed).order_by(HarvestSeed.id)).scalars():
    sys.stdout.write(json.dumps({\"id\":r.id,\"code\":r.code,\"cls\":r.cls,\"repo\":r.repo,\"path\":r.path,\"line\":r.line},ensure_ascii=False)+\"\n\")
"' 2>/dev/null | grep -vE "Welcome to vast|Have fun|authentication fails" > "$CORPUS"
echo ">>> экспортировано: $(wc -l < "$CORPUS") сидов → $CORPUS"

python "$ROOT/tools/audit/prep_audit.py" "$CORPUS"
echo ">>> готово. Запуск аудита: Workflow scriptPath=tools/audit/clean_audit_workflow.js, args=<manifest.json>"
