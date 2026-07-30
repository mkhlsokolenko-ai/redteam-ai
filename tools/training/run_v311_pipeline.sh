#!/usr/bin/env bash
# v3.1.1 пайплайн НА БОКСЕ (под nohup): before(v3.1-адаптер на НОВОМ val 2046) ->
# train v3.1.1 (корпус+скрап c3/b8/d4/хвост) -> after -> compare.
# v3.1-адаптер сохранён отдельно как hound-surface-adapter-v31 (before);
# train перезапишет hound-surface-adapter (=v3.1.1).
set -euo pipefail
cd /root/RedTeam
PY=/root/RedTeam/.venv-train/bin/python
export PYTHONUTF8=1 TOKENIZERS_PARALLELISM=false

log(){ echo "[$(date +%H:%M:%S)] $*"; }

log "=== корпус v3.1.1 в data/training (залит с локалки) ==="
wc -l data/training/surface_train.jsonl data/training/surface_val.jsonl

log "=== [1/4] BEFORE: v3.1-адаптер (hound-surface-adapter-v31) на НОВОМ val 2046 ==="
$PY tools/bench/bench_hound.py --adapter hound-surface-adapter-v31 \
    --eval data/training/surface_val.jsonl --tag v31-newval \
    --out data/bench/v31-newval.json

log "=== [2/4] TRAIN v3.1.1 (5 эпох, r32/a64, ускоренный тренер) — перезапишет hound-surface-adapter ==="
$PY tools/training/train_hound_surface.py

log "=== [3/4] AFTER: v3.1.1-адаптер на НОВОМ val 2046 ==="
$PY tools/bench/bench_hound.py --adapter hound-surface-adapter \
    --eval data/training/surface_val.jsonl --tag v311 \
    --out data/bench/v311.json

log "=== [4/4] COMPARE v3.1 -> v3.1.1 ==="
$PY tools/bench/bench_hound.py --compare data/bench/v31-newval.json data/bench/v311.json | tee data/bench/compare-v311.txt

log "=== ГОТОВО ==="
touch /root/RedTeam/V311_DONE
