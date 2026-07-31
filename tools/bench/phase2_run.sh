#!/usr/bin/env bash
# Red Team AI — Фаза 2: каскад на held-out для победителя Фазы 1 (v312ds).
# Стратег-32B → Верификатор-8B-17cls → assemble → скор тем же bench_models.
set -u
cd /root/RedTeam
PY=.venv-train/bin/python
TAG=v312ds
HELD=data/bench/heldout_ALL.bench.jsonl
GATE=data/bench/models/pred-$TAG.jsonl
OUT=data/bench/models
S_OUT=$OUT/casc-$TAG-strateg.jsonl
V_OUT=$OUT/casc-$TAG-verifier.jsonl
FINAL=$OUT/pred-casc-$TAG.jsonl

echo "==== СТАДИЯ Стратег-32B ===="
$PY tools/bench/phase2_cascade.py --stage strateg --pred "$GATE" --heldout "$HELD" \
    --out "$S_OUT" --batch 8 --max-len 4096 --max-new 24 || { echo FAIL_STRATEG; exit 1; }

echo "==== СТАДИЯ Верификатор-8B-17cls ===="
$PY tools/bench/phase2_cascade.py --stage verifier --in "$S_OUT" --heldout "$HELD" \
    --out "$V_OUT" --batch 16 --max-len 3072 --max-new 48 || { echo FAIL_VERIFIER; exit 1; }

echo "==== assemble + score ===="
$PY tools/bench/phase2_cascade.py --stage assemble --in "$V_OUT" --out "$FINAL"
$PY tools/bench/bench_models.py --pred-file "$FINAL" --test "$HELD" \
    --tag "Red_Team-casc-$TAG" --out "$OUT/"
echo "PHASE2_DONE"
