#!/usr/bin/env bash
# Офсайт-копия БД: стянуть дампы app-tier → локальный Desktop\RedTeam-BACKUP\db (запуск с ноута периодически).
# Автоматический сейф-нет — ротируемый локальный бэкап НА app-tier (backup_db.sh по крону); это — офсайт-дубль.
set -euo pipefail
APP="${APP_HOST:-5.129.192.63}"
KEY="${APP_KEY:-$HOME/.ssh/id_ed25519}"
DEST="${OFFSITE_DIR:-$HOME/Desktop/RedTeam-BACKUP/db}"
mkdir -p "$DEST"
scp -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -i "$KEY" \
  "root@$APP:/opt/redteam/backups/redteam-*.sql.gz" "$DEST/" 2>&1 | grep -vE "Warning|Welcome|Have fun" || true
_latest=$(ls -1t "$DEST"/redteam-*.sql.gz 2>/dev/null | head -1)
echo "офсайт-копия БД → $DEST ($(ls -1 "$DEST"/redteam-*.sql.gz 2>/dev/null | wc -l) дампов, свежий: ${_latest##*/})"

# Снапшот durable-стока меток маховика (harvest_seeds → JSONL, снимается кроном на app-tier каждые 30 мин).
# Тянем свежий — офсайт-дубль корпуса дообучения (переживает падёж и GPU-бокса, и app-tier).
HDEST="${OFFSITE_HARVEST_DIR:-$HOME/Desktop/RedTeam-BACKUP/harvest}"
mkdir -p "$HDEST"
scp -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -i "$KEY" \
  "root@$APP:/opt/redteam/backups/harvest/latest.jsonl.gz" "$HDEST/harvest_seeds_$(date +%Y%m%d_%H%M).jsonl.gz" 2>&1 | grep -vE "Warning|Welcome|Have fun" || true
echo "офсайт-копия стока → $HDEST ($(ls -1 "$HDEST"/harvest_seeds_*.jsonl.gz 2>/dev/null | wc -l) снапшотов меток)"
