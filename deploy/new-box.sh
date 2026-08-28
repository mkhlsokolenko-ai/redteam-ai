#!/usr/bin/env bash
# ==========================================================================
# Red-Team: ПЕРЕЕЗД НА НОВЫЙ GPU-БОКС ОДНОЙ КОМАНДОЙ.
# Бокс qudata эфемерный (падает с ошибкой → аренда нового). Раньше при каждой смене
# приходилось руками: заливать код, гонять provision, прописывать .easm_secret и
# перецеливать worker-tunnel в docker-compose. Теперь — один прогон:
#
#     ./deploy/new-box.sh ssh4.qudata.ai 17952
#
# Что делает:
#   1) заливает tools/ + адаптер Гончей на бокс
#   2) пишет /root/RedTeam/.easm_secret (SERPER_KEY + HARVEST_SINK_URL/SECRET — durable-маховик)
#   3) запускает provision.sh (uv+py3.12, vLLM cu129, скачка AWQ-моделей, мерж, подъём каскада)
#   4) ждёт health 8902/8903/8904/8910
#   5) перецеливает app-tier worker-tunnel (BOX_SSH_HOST/PORT в .env) + рестарт
#   6) сквозной smoke-тест: app-tier → тоннель → бокс /health
#
# Секреты берутся из окружения или из deploy/.box-secrets (в git НЕ коммитим):
#   SERPER_KEY=...            # ключ serper.dev (доркинг L2b); пусто → доркинг no-op
#   HARVEST_SINK_SECRET=...   # тот же, что в app-tier .env (durable-сток меток)
# Пути (по умолчанию под текущую инсталляцию, переопределяются env):
#   BOX_KEY=/tmp/rtkey/id  APP_HOST=5.129.192.63  APP_KEY=~/.ssh/id_ed25519
# ==========================================================================
set -euo pipefail
HOST="${1:?Использование: new-box.sh <ssh_host> <ssh_port>}"
PORT="${2:?Использование: new-box.sh <ssh_host> <ssh_port>}"
ROOT_REPO="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_REPO"

BOX_KEY="${BOX_KEY:-/tmp/rtkey/id}"
APP_HOST="${APP_HOST:-5.129.192.63}"
APP_KEY="${APP_KEY:-$HOME/.ssh/id_ed25519}"
SINK_URL="${HARVEST_SINK_URL:-https://red-team.tech/internal/harvest-seed}"
[ -f deploy/.box-secrets ] && . deploy/.box-secrets       # SERPER_KEY / HARVEST_SINK_SECRET
SERPER_KEY="${SERPER_KEY:-}"
HARVEST_SINK_SECRET="${HARVEST_SINK_SECRET:-}"

SSHO="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -o ServerAliveInterval=15"
BOX="ssh $SSHO -i $BOX_KEY -p $PORT root@$HOST"
APP="ssh $SSHO -i $APP_KEY root@$APP_HOST"
say(){ printf '\n\033[1;36m== %s\033[0m\n' "$*"; }
die(){ printf '\033[1;31mОШИБКА: %s\033[0m\n' "$*" >&2; exit 1; }

[ -f "$BOX_KEY" ] || die "нет ключа бокса $BOX_KEY"
[ -f data/models/hound-v3final-3b/adapter_model.safetensors ] || die "нет адаптера Гончей v3 (git lfs pull)"

say "0/6 Проверка связи + СВОБОДНОЙ VRAM (шаренный/зомби GPU → OOM на мерже)"
$BOX 'echo ok; nvidia-smi --query-gpu=name,memory.total,memory.free --format=csv,noheader' || die "бокс недоступен"
FREE=$($BOX 'nvidia-smi --query-gpu=memory.free --format=csv,noheader,nounits' 2>/dev/null | tr -dc '0-9')
[ "${FREE:-0}" -ge 28000 ] || die "свободно ${FREE:-0}MiB < 28GB — каскаду ~26-27ГБ мало (шаренный GPU gpu_frac<1 или зомби). Возьми dedicated (gpu_frac=1), не провижу."

say "1/6 Заливка кода + адаптера"
tar czf - --exclude=__pycache__ --exclude='sandbox/gen' tools | $BOX 'mkdir -p /root/RedTeam && tar xzf - -C /root/RedTeam'
tar czf - data/models/hound-v3final-3b | $BOX 'tar xzf - -C /root/RedTeam'
echo "  код+адаптер на боксе"

say "2/6 Секрет доркинга + durable-маховик (.easm_secret)"
$BOX "cat > /root/RedTeam/.easm_secret <<EOF
export SERPER_KEY='$SERPER_KEY'
export HARVEST_SINK_URL='$SINK_URL'
export HARVEST_SINK_SECRET='$HARVEST_SINK_SECRET'
EOF
chmod 600 /root/RedTeam/.easm_secret"
[ -n "$SERPER_KEY" ] || echo "  ⚠ SERPER_KEY пуст — доркинг L2b будет no-op (задай в deploy/.box-secrets)"
[ -n "$HARVEST_SINK_SECRET" ] || echo "  ⚠ HARVEST_SINK_SECRET пуст — метки не польются в app-tier-сток"

say "3/6 provision.sh (detached; uv+vLLM+модели+мерж+подъём ~15-20 мин)"
$BOX 'mkdir -p /root/RedTeam/logs; setsid nohup bash /root/RedTeam/tools/worker/provision.sh >/root/RedTeam/logs/provision.log 2>&1 </dev/null & echo "  provision PID $!"'

say "4/6 Ожидание health 8902/8904/8910 (до ~30 мин; классик :8903 убран — Гончая v3final)"
ok=0
for i in $(seq 1 180); do
  up=$($BOX 'n=0; for p in 8902 8904 8910; do curl -sf 127.0.0.1:$p/health >/dev/null 2>&1 && n=$((n+1)); done; echo $n' 2>/dev/null || echo 0)
  printf "\r  поднято сервисов: %s/3  (попытка %s)   " "$up" "$i"
  [ "$up" = 3 ] && { ok=1; echo; break; }
  sleep 10
done
[ "$ok" = 1 ] || { echo; $BOX 'tail -30 /root/RedTeam/logs/provision.log'; die "каскад не поднялся — см. лог выше"; }
echo "  ✅ каскад поднят (8902 Гончая-v3final · 8904 Экзекьютер · 8910 serve_scan)"

say "4.5/6 Крон ежедневного харвеста (02-06 MSK) — восстановить на новом боксе"
$BOX 'apt-get install -y -qq cron >/dev/null 2>&1; service cron start 2>/dev/null
  CR="0 23 * * * cd /root/RedTeam && WINDOW_SEC=14400 CAP=20 TARGET=100 WORKERS=2 setsid bash tools/argus/harvest_loop.sh >>logs/harvest_cron.log 2>&1"
  ( crontab -l 2>/dev/null | grep -v harvest_loop; echo "$CR" ) | crontab -
  echo "  крон харвеста восстановлен"'

say "5/6 Перецелка app-tier worker-tunnel → $HOST:$PORT"
$APP "cd /opt/redteam/backend/deploy
  sed -i '/^BOX_SSH_HOST=/d;/^BOX_SSH_PORT=/d' .env
  printf 'BOX_SSH_HOST=%s\nBOX_SSH_PORT=%s\n' '$HOST' '$PORT' >> .env
  docker compose -f docker-compose.prod.yml up -d worker-tunnel"
echo "  тоннель перенаправлен, ждём переподключения…"; sleep 10

say "6/6 Сквозной smoke-тест (app-tier → тоннель → бокс :8910)"
res=$($APP 'docker compose -f /opt/redteam/backend/deploy/docker-compose.prod.yml exec -T backend sh -c "curl -sf http://worker-tunnel:8910/health" 2>/dev/null' || echo FAIL)
if echo "$res" | grep -qiE 'ok|healthy|status'; then
  echo "  ✅ app-tier видит каскад через тоннель: $res"
else
  echo "  ⚠ тоннель ещё не прогрелся или /health не отвечает — проверь: docker compose logs worker-tunnel"
fi

printf '\n\033[1;32mГОТОВО. Переезд на %s:%s завершён.\033[0m\n' "$HOST" "$PORT"
echo "Метки маховика теперь льются в app-tier (durable) — падёж бокса их не теряет."
