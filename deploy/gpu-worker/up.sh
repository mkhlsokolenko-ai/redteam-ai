#!/usr/bin/env bash
# Red Team AI — GPU-воркер «в 1 клик»: preflight → build → up → health → подсказки.
# Идемпотентно. Требует docker + nvidia-container-toolkit.
#   cd deploy/gpu-worker && ./up.sh
set -euo pipefail
cd "$(dirname "$0")"
COMPOSE="docker compose"
say() { printf '\n\033[1;36m== %s\033[0m\n' "$*"; }
die() { printf '\033[1;31mОШИБКА: %s\033[0m\n' "$*" >&2; exit 1; }

say "1/4 Preflight"
command -v docker >/dev/null || die "docker не установлен"
docker compose version >/dev/null 2>&1 || COMPOSE="docker-compose"
$COMPOSE version >/dev/null 2>&1 || die "docker compose недоступен"
docker run --rm --gpus all nvidia/cuda:12.8.0-base-ubuntu22.04 nvidia-smi >/dev/null 2>&1 \
  || die "docker не видит GPU. Установи nvidia-container-toolkit и перезапусти docker."
echo "  docker + GPU OK ($COMPOSE)"

say "2/4 Конфиг"
[ -f .env ] || { cp .env.example .env; echo "  создан .env из примера — смени GRAFANA_ADMIN_PASSWORD"; }

say "3/4 Сборка образа + старт (первый раз долго: torch/CUDA + скачивание баз ~14ГБ)"
$COMPOSE up -d --build

say "4/4 Ожидание health каскада (:8910) — базы качаются в hf-cache, первый старт до ~15 мин"
ok=0
for i in $(seq 1 120); do
  if docker compose exec -T worker curl -sf http://127.0.0.1:8910/health >/dev/null 2>&1; then ok=1; break; fi
  sleep 10; printf "."
done
[ "$ok" = 1 ] && echo " каскад UP" || { echo " НЕ ПОДНЯЛСЯ"; $COMPOSE logs --tail 60 worker; die "worker health-fail"; }

GRAFANA_PORT=$(grep -E '^GRAFANA_PORT=' .env | cut -d= -f2 || echo 3000)
say "ГОТОВО"
echo "  Grafana:   http://localhost:${GRAFANA_PORT:-3000}  (admin / см. .env)  → дашборд «Red Team GPU-воркер»"
echo "  Каскад:    внутри сети compose (worker:8910), наружу не публикуется"
echo "  Логи:      $COMPOSE logs -f worker"
echo "  Стоп:      $COMPOSE down     (данные Grafana/Prometheus/hf-cache сохраняются в томах)"
