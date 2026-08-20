#!/bin/bash
# Частый снапшот durable-стока меток маховика из Postgres (harvest_seeds) → JSONL (формат confirmed_seeds.jsonl).
# Живёт на app-tier: cron */30 * * * * .../snapshot_harvest.sh (деплой в /opt/redteam/backend/deploy/).
# Источник = БД app-tier — argus_harvest.sink_push реплицирует туда каждый confirmed-сид в реальном времени,
# поэтому снапшот ПЕРЕЖИВАЕТ ПАДЁЖ GPU-бокса by design (данные уже off-box). Ротация 48 файлов (=сутки при 30 мин).
# Локаль тянет latest.jsonl.gz через tools/backup/pull_backups.sh (офсайт-дубль корпуса дообучения).
set -e
OUT=/opt/redteam/backups/harvest
mkdir -p "$OUT"
TS=$(date +%Y%m%d_%H%M)
F="$OUT/harvest_seeds_$TS.jsonl.gz"
docker exec redteam-backend-1 python -c "
from app.db import SessionLocal
from app.models import HarvestSeed
from sqlalchemy import select
import json,sys
db=SessionLocal()
for r in db.execute(select(HarvestSeed).order_by(HarvestSeed.id)).scalars():
    sys.stdout.write(json.dumps({'id':r.id,'code':r.code,'cls':r.cls,'repo':r.repo,'path':r.path,'line':r.line},ensure_ascii=False)+'\n')
" | gzip > "$F"
ln -sf "$(basename "$F")" "$OUT/latest.jsonl.gz"
CNT=$(zcat "$F" | wc -l)
echo "$(date '+%F %T') snapshot lines=$CNT -> $F"
ls -1t "$OUT"/harvest_seeds_*.jsonl.gz | tail -n +49 | xargs -r rm -f
