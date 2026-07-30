#!/usr/bin/env bash
# v3.1 пайплайн НА БОКСЕ (под nohup): before(baseline на НОВОМ val) -> train v3.1 -> after -> compare.
# baseline-адаптер сохранён отдельно (hound-baseline-adapter); train перезапишет hound-surface-adapter.
set -euo pipefail
cd /root/RedTeam
PY=/root/RedTeam/.venv-train/bin/python
export PYTHONUTF8=1 TOKENIZERS_PARALLELISM=false

log(){ echo "[$(date +%H:%M:%S)] $*"; }

log "=== ставим НОВЫЙ корпус в data/training (старый уже отбенчен, baseline-адаптер сохранён) ==="
cp -f data/training_v31/surface_train.jsonl data/training/surface_train.jsonl
cp -f data/training_v31/surface_val.jsonl   data/training/surface_val.jsonl
wc -l data/training/surface_*.jsonl

log "=== [1/4] BEFORE: baseline-адаптер на НОВОМ val ==="
$PY tools/bench/bench_hound.py --adapter hound-baseline-adapter \
    --eval data/training/surface_val.jsonl --tag baseline-newval \
    --out data/bench/baseline-newval.json

log "=== [2/4] TRAIN v3.1 (5 эпох, r32/a64, ребаланс-корпус) — перезапишет hound-surface-adapter ==="
$PY tools/training/train_hound_surface.py

log "=== [3/4] AFTER: v3.1-адаптер на НОВОМ val ==="
$PY tools/bench/bench_hound.py --adapter hound-surface-adapter \
    --eval data/training/surface_val.jsonl --tag v31 \
    --out data/bench/v31.json

log "=== [4/4] COMPARE before -> after ==="
$PY tools/bench/bench_hound.py --compare data/bench/baseline-newval.json data/bench/v31.json | tee data/bench/compare.txt

log "=== ГОТОВО ==="
touch /root/RedTeam/V31_DONE
