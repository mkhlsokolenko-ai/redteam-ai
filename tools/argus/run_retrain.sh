#!/usr/bin/env bash
# 🧬👁 Маховик — РУЧНОЙ ретрейн-цикл (за VRAM-гейтом + eval-гейтом argus_cycle).
# ⚠️ GPU-ТЯЖЁЛЫЙ: серв держит ~43/46ГБ. Учить параллельно НЕЛЬЗЯ. Порядок:
#   1) пауза серва (освободить VRAM):  pkill -f serve_hound_vllm; pkill -f serve_gemma_vllm  (Экзекьютер оставь для Мутанта)
#      … либо запускай на ОТДЕЛЬНОМ арендном боксе с этим же кодом+корпусом.
#   2) bash tools/argus/run_retrain.sh [--promote]     (без флага — dry-run гейта, НЕ выкатывает)
#   3) подними серв обратно (start_all.sh).
# Безопасность: argus_cycle промоутит адаптер ТОЛЬКО если candidate ≥ prod на РЕАЛЬНОМ held-out
# (правило: мутант-ретрейн 0.733<0.752 был бы отклонён). Без --promote — только показывает вердикт.
set -eu
ROOT="${ROOT:-/root/RedTeam}"
cd "$ROOT"
PY="$ROOT/.venv/bin/python"
PROMOTE="${1:-}"

CONF="$ROOT/data/argus/confirmed_seeds.jsonl"
MUT="$ROOT/data/mutant/mutant_gold.jsonl"
HELDOUT="$ROOT/data/bench/heldout_ALL.bench.jsonl"
PROD_ADAPTER="$ROOT/data/models/hound-surface-adapter-v312ds"

echo "=== [1/2] 🧬 МУТАНТ на реальных сидах (deepseek-вариации, /executor-verify) ==="
if [ -s "$CONF" ] && [ -n "${DEEPSEEK_API_KEY:-${ROUTERAI_API_KEY:-}}" ]; then
  "$PY" tools/mutant/mutant_exec.py --seeds "$CONF" --out "$MUT" --executor-url http://127.0.0.1:8904 || \
    echo "!! Мутант упал (не критично — идём на сидах Аргуса)"
else
  echo "   пропуск Мутанта (нет сидов или ключа deepseek/routerai) — цикл пойдёт на Аргус-сидах"
fi

echo "=== [2/2] 👁 ARGUS_CYCLE: gather+merge+retrain+EVAL-ГЕЙТ (promote=${PROMOTE:-dry-run}) ==="
"$PY" tools/argus/argus_cycle.py \
  --confirmed "$CONF" --mutant "$MUT" \
  --heldout "$HELDOUT" --prod-adapter "$PROD_ADAPTER" \
  --base-train data/training/surface_train.jsonl --base-val data/training/surface_val.jsonl \
  ${PROMOTE:+$PROMOTE}
echo ">>> цикл завершён. Если промоут прошёл — перезапусти Гончую с новым адаптером (start_all.sh)."
