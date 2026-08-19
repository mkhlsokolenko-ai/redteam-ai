#!/usr/bin/env bash
# ==========================================================================
# Ежедневный бэкап Postgres app-tier (redteam). pg_dump из контейнера → gzip → ротация.
# Крон (root на 5.129.192.63):  30 3 * * * /opt/redteam/backend/deploy/backup_db.sh >> /opt/redteam/backups/backup.log 2>&1
# Восстановление:  gunzip -c redteam-YYYYMMDD-HHMM.sql.gz | docker compose -f <compose> exec -T postgres psql -U redteam -d redteam
#   (дамп с --clean --if-exists → сам дропает+создаёт объекты, идемпотентно).
# ==========================================================================
set -euo pipefail
DIR="${BACKUP_DIR:-/opt/redteam/backups}"
COMPOSE="${COMPOSE_FILE:-/opt/redteam/backend/deploy/docker-compose.prod.yml}"
KEEP="${KEEP_DAILY:-30}"                       # держим последние N дампов (11МБ БД → место не проблема)
mkdir -p "$DIR"
cd "$(dirname "$COMPOSE")"

U=$(docker compose -f "$COMPOSE" exec -T postgres printenv POSTGRES_USER | tr -d '\r')
DB=$(docker compose -f "$COMPOSE" exec -T postgres printenv POSTGRES_DB | tr -d '\r')
TS=$(date +%Y%m%d-%H%M)
OUT="$DIR/redteam-$TS.sql.gz"

docker compose -f "$COMPOSE" exec -T postgres \
  pg_dump -U "$U" --no-owner --clean --if-exists "$DB" | gzip -9 > "$OUT"

# верификация: gzip валиден И файл не пустой (иначе — снести битый, ошибка)
if [ ! -s "$OUT" ] || ! gzip -t "$OUT" 2>/dev/null; then
  echo "$(date '+%F %T') !! BACKUP FAIL (пустой/битый gzip): $OUT" >&2
  rm -f "$OUT"; exit 1
fi

# ротация: оставить последние KEEP по дате-в-имени
ls -1t "$DIR"/redteam-*.sql.gz 2>/dev/null | tail -n +$((KEEP + 1)) | xargs -r rm -f
echo "$(date '+%F %T') OK $OUT ($(du -h "$OUT" | cut -f1)), всего дампов: $(ls -1 "$DIR"/redteam-*.sql.gz 2>/dev/null | wc -l)"
