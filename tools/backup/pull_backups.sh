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
echo "офсайт-копия → $DEST ($(ls -1 "$DEST"/redteam-*.sql.gz 2>/dev/null | wc -l) дампов, свежий: ${_latest##*/})"
