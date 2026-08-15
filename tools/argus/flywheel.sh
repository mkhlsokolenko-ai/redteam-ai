#!/usr/bin/env bash
# 🧬👁 Маховик — статус-репорт (безопасно, БЕЗ GPU). Цель крона: видеть накопление реальных
# сидов из живого прод-трафика (Аргус-harvest в serve_scan) + Мутант-gold, и подсказывать,
# когда пора ретрейнить Гончую (ретрейн — РУЧНОЙ, за VRAM-гейтом: серв держит 43/46ГБ,
# учить параллельно нельзя → пауза серва ИЛИ отдельный бокс).
#
# Запуск: bash tools/argus/flywheel.sh        (репорт)
# Крон (недельный, воскр. 04:00): в crontab на боксе, см. DEVLOG.
set -u
ROOT="${ROOT:-/root/RedTeam}"
CONF="$ROOT/data/argus/confirmed_seeds.jsonl"
MUT="$ROOT/data/mutant/mutant_gold.jsonl"
MIN_NEW="${MIN_NEW:-100}"          # порог argus_cycle: меньше — тонкий срез, не двигает метрику

cnt(){ [ -f "$1" ] && grep -c . "$1" 2>/dev/null || echo 0; }
c_conf=$(cnt "$CONF"); c_mut=$(cnt "$MUT"); total=$((c_conf + c_mut))

echo "=== МАХОВИК $(date -u +%F\ %T)Z ==="
echo "👁 Аргус confirmed-seeds (прод-трафик): $c_conf"
echo "🧬 Мутант gold:                        $c_mut"
echo "Σ реальных позитивов:                  $total (порог ретрейна --min-new=$MIN_NEW)"
if [ -f "$CONF" ]; then
  echo "--- по классам (Аргус) ---"
  grep -oE '"cls":\s*"[^"]+"' "$CONF" 2>/dev/null | sed -E 's/.*"([^"]+)"$/\1/' | sort | uniq -c | sort -rn | head -20
fi
if [ "$total" -ge "$MIN_NEW" ]; then
  echo ">>> ГОТОВ К РЕТРЕЙНУ ($total ≥ $MIN_NEW). Запусти в VRAM-окне (пауза серва):"
  echo "    bash tools/argus/run_retrain.sh --promote"
else
  echo ">>> Копим дальше ($total < $MIN_NEW) — harvest продолжается на каждом прод-скане."
fi
