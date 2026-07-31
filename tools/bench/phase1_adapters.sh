#!/usr/bin/env bash
# Red Team AI — Фаза 1: прогон ВСЕХ адаптеров Гончей на публикуемом held-out,
# скоринг тем же bench_models. Выбор лучшего по recall+load (гейт-вью).
set -u
cd /root/RedTeam
PY=.venv-train/bin/python
TEST=data/bench/heldout_ALL.bench.jsonl
OUT=data/bench/models
SYSREF=data/training/surface_val.jsonl
mkdir -p "$OUT"

# tag -> adapter path (BASE = zero-shot Qwen2.5-Coder-3B, пол)
declare -A ADAPS=(
  [BASE]=BASE
  [v1surface]=data/models/hound-surface-adapter
  [v3]=data/models/hound-surface-adapter-v3
  [v311]=data/models/hound-surface-adapter-v311
  [v312ds]=data/models/hound-surface-adapter-v312ds
  [v312p1]=data/models/hound-surface-adapter-v312p1
  [v312p2]=data/models/hound-surface-adapter-v312p2
)
ORDER=(BASE v1surface v3 v311 v312ds v312p1 v312p2)

for tag in "${ORDER[@]}"; do
  ad="${ADAPS[$tag]}"
  pred="$OUT/pred-$tag.jsonl"
  echo "==== [$tag] adapter=$ad ===="
  $PY tools/bench/hound_predict.py --adapter "$ad" --test "$TEST" \
      --out "$pred" --sys-ref "$SYSREF" --batch 32 --max-new 96 || { echo "FAIL predict $tag"; continue; }
  $PY tools/bench/bench_models.py --pred-file "$pred" --test "$TEST" \
      --tag "Red_Team-$tag" --out "$OUT/" || { echo "FAIL score $tag"; continue; }
done
echo "PHASE1_DONE"
