#!/usr/bin/env bash
# ==========================================================================
# Пайплайн НАКОПЛЕНИЯ на дефицитные (слабые) классы. Раунд =
#   дефицит-репорт → harvest (scrape→Semgrep→Экзекьютер verify, CAP душит d3, слабые набираются)
#   → Мутант (within-class экспансия ДЕФИЦИТНЫХ сидов → mutant_gold) → репорт.
# Копит confirmed_seeds.jsonl + mutant_gold.jsonl — argus_cycle читает ОБА для курированного ретрейна
# (CANON-фильтр + cap-overrides). Гонять на GPU-боксе с Экзекьютером :8904; Мутант грузит свой judge
# (24B) → ТОЛЬКО в окно без прод-нагрузки (или на выделенном боксе).
#
#   ROUNDS=3 HARVEST_TARGET=150 CAP=40 WORKERS=2 JUDGE_BASE=<путь> bash tools/argus/deficit_ramp.sh
# Без JUDGE_BASE Мутант пропускается (только harvest-накопление).
# ==========================================================================
set -uo pipefail
ROOT="${ROOT:-/root/RedTeam}"; cd "$ROOT"
PY="${PY:-$ROOT/.venv/bin/python}"
CONF="$ROOT/data/argus/confirmed_seeds.jsonl"
MUT="$ROOT/data/mutant/mutant_gold.jsonl"
ROUNDS="${ROUNDS:-3}"; TARGET_PER="${TARGET_PER:-40}"
HARVEST_TARGET="${HARVEST_TARGET:-150}"; CAP="${CAP:-40}"; WORKERS="${WORKERS:-2}"
WINDOW_SEC="${WINDOW_SEC:-5400}"          # тайм-бокс harvest-раунда (0=без лимита)
MUT_VARIANTS="${MUT_VARIANTS:-4}"; JUDGE_BASE="${JUDGE_BASE:-}"
mkdir -p "$(dirname "$MUT")"
say(){ printf '\n\033[1;36m== %s\033[0m\n' "$*"; }

report(){ "$PY" tools/argus/deficit_report.py --local "$CONF" "$MUT" --target "$TARGET_PER" 2>/dev/null || true; }

for r in $(seq 1 "$ROUNDS"); do
  say "РАУНД $r/$ROUNDS — дефицит ДО"
  report
  # 1) harvest: копит confirmed_seeds + durable-сток. CAP=цель → покрытые классы стопаются, слабые копятся.
  say "harvest (TARGET=$HARVEST_TARGET CAP=$CAP WORKERS=$WORKERS window=${WINDOW_SEC}s)"
  TARGET="$HARVEST_TARGET" CAP="$CAP" WORKERS="$WORKERS" WINDOW_SEC="$WINDOW_SEC" \
    bash tools/argus/harvest_loop.sh || echo "  harvest-раунд завершён/прерван"
  # 2) Мутант: within-class экспансия сидов (доп-корпус для слабых). ОГОВОРКА (DEVLOG): синтетик-мутанты
  #    слабо двигают метрику — вторичный рычаг; главный = реальный harvest выше.
  if [ -n "$JUDGE_BASE" ] && [ -s "$CONF" ]; then
    say "Мутант (variants=$MUT_VARIANTS judge=$JUDGE_BASE)"
    "$PY" tools/mutant/mutant_exec.py --confirmed "$CONF" --judge-base "$JUDGE_BASE" \
        --variants "$MUT_VARIANTS" --out "$MUT" || echo "  Мутант-раунд завершён/прерван"
  else
    echo "  Мутант ПРОПУЩЕН (JUDGE_BASE пуст) — задай для within-class экспансии слабых"
  fi
done

say "ИТОГ — дефицит ПОСЛЕ"
report
echo ""
echo "Готово. Курированный ретрейн подхватит накопленное:"
echo "  argus_cycle читает $CONF + $MUT → CANON-фильтр + cap-overrides 'd3_rag_ingest=12,b8_sandbox_escape=10'"
echo "  → чистый ретрейн 2-3 эпохи, гейт ≥ прод (train_remote с ними же)."
