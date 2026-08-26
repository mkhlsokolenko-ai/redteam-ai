#!/bin/bash
# ⚠️ УСТАРЕЛО — старый role-based каскад (hound/verifier/executor отдельными контейнерами).
# Канон one-click с мониторингом: deploy/gpu-worker/up.sh (Grafana/Prometheus/DCGM, serve_scan-образ).
#
# Red Team AI — АВТОМАТИЧЕСКИЙ рунбук разворачивания из образа.
# Одна команда: preflight → адаптеры(LFS) → build → up → health → smoke-test.
# Идемпотентен: повторный запуск не ломает поднятое.
#
#   cd deploy && ./deploy.sh
#
set -euo pipefail
cd "$(dirname "$0")"                 # deploy/
ROOT="$(cd .. && pwd)"
COMPOSE="docker compose"
say() { printf '\n\033[1;36m== %s\033[0m\n' "$*"; }
die() { printf '\033[1;31mОШИБКА: %s\033[0m\n' "$*" >&2; exit 1; }

# ── 1) PREFLIGHT ────────────────────────────────────────────────────────────
say "1/6 Preflight"
command -v docker >/dev/null || die "docker не установлен"
docker compose version >/dev/null 2>&1 || COMPOSE="docker-compose"
$COMPOSE version >/dev/null 2>&1 || die "docker compose недоступен"
command -v git >/dev/null || die "git не установлен"
# GPU-доступ у docker (nvidia-container-toolkit)
if ! docker run --rm --gpus all nvidia/cuda:12.8.0-base-ubuntu22.04 nvidia-smi >/dev/null 2>&1; then
  die "docker не видит GPU. Установи nvidia-container-toolkit и перезапусти docker."
fi
echo "  docker + GPU OK ($COMPOSE)"

# ── 2) КОНФИГ ───────────────────────────────────────────────────────────────
say "2/6 Конфиг"
[ -f .env ] || { cp .env.example .env; echo "  создан deploy/.env из примера — проверь EXECUTOR_MODEL"; }
set -a; . ./.env; set +a

# ── 3) АДАПТЕРЫ (git LFS) ────────────────────────────────────────────────────
say "3/6 Адаптеры (LoRA, git-LFS)"
if command -v git-lfs >/dev/null; then
  ( cd "$ROOT" && git lfs install --local >/dev/null 2>&1 || true
    git lfs pull --include "data/models/${HOUND_ADAPTER_DIR:-hound-surface-adapter-v312ds}/*,data/models/${VERIFIER_ADAPTER_DIR:-verifier-8b-adapter}/*" 2>/dev/null || git lfs pull )
  echo "  адаптеры подтянуты"
else
  echo "  ВНИМАНИЕ: git-lfs не найден — убедись, что data/models/*/adapter_model.safetensors не LFS-указатели"
fi
for d in "${HOUND_ADAPTER_DIR:-hound-surface-adapter-v312ds}" "${VERIFIER_ADAPTER_DIR:-verifier-8b-adapter}"; do
  f="$ROOT/data/models/$d/adapter_model.safetensors"
  [ -f "$f" ] || die "нет адаптера $f (git lfs pull?)"
  [ "$(stat -c%s "$f" 2>/dev/null || stat -f%z "$f")" -gt 100000 ] || die "$f похоже LFS-указатель (git lfs pull)"
done

# ── 4) BUILD ────────────────────────────────────────────────────────────────
say "4/6 Сборка образа (torch+CUDA — первый раз долго)"
$COMPOSE build

# ── 5) UP + HEALTH ──────────────────────────────────────────────────────────
say "5/6 Старт стадий + ожидание health (базы качаются в hf-cache — первый старт долгий)"
$COMPOSE up -d
declare -A P=( [hound]=8903 [verifier]=8900 [executor]=8904 )
for svc in hound verifier executor; do
  printf "  %s (:%s) " "$svc" "${P[$svc]}"
  ok=0
  for i in $(seq 1 120); do            # до ~20 мин (загрузка+скачивание баз)
    if curl -sf "http://127.0.0.1:${P[$svc]}/health" >/dev/null 2>&1; then ok=1; break; fi
    sleep 10; printf "."
  done
  [ "$ok" = 1 ] && echo " OK" || { echo " НЕ ПОДНЯЛСЯ"; $COMPOSE logs --tail 40 "$svc"; die "$svc health-fail"; }
done

# ── 6) SMOKE-TEST ───────────────────────────────────────────────────────────
say "6/6 Smoke-test (реальный вызов каждой стадии)"
curl -sf -X POST http://127.0.0.1:8903/surface -H 'Content-Type: application/json' \
  -d '{"code":"@app.route(\"/u/<id>\")\ndef u(id): return db.query(\"select * from users where id=%s\"%id)"}' \
  && echo "  🐕 Гончая OK"
curl -sf -X POST http://127.0.0.1:8904/executor -H 'Content-Type: application/json' \
  -d '{"class":"b8_sandbox_escape","code":"tool(\"bash\", lambda cmd: subprocess.run(cmd, shell=True))  # cmd from user chat"}' \
  && echo "  🎯 Экзекьютер OK"

say "ГОТОВО. Каскад поднят (127.0.0.1: 8903/8900/8904)."
echo "Прогон по репо:   $COMPOSE run --rm orchestrator --repo owner/name --verifier-url http://verifier:8900"
echo "Логи:             $COMPOSE logs -f executor"
echo "Стоп:             $COMPOSE down"
