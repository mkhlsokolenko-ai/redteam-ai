#!/usr/bin/env bash
# Red Team AI — Фаза 3 на боксе (всегда онлайн). Ключ читается из /root/RedTeam/.ra_key
# (не в argv). Резюмируемо через {tag}.raw.jsonl. Тот же held-out и скоринг, что у каскада.
set -u
cd /root/RedTeam || exit 1
PY=python3
TEST=data/bench/heldout_ALL.bench.jsonl
OUT=data/bench/models
BASE=https://routerai.ru/api/v1

export ROUTERAI_API_KEY="$(tr -d '\r\n' < /root/RedTeam/.ra_key)"
[ -n "$ROUTERAI_API_KEY" ] || { echo "НЕТ ключа RouterAI"; exit 1; }
echo "key len=${#ROUTERAI_API_KEY}"

declare -A M=(
  [sonnet46]="anthropic/claude-sonnet-4.6"
  [gpt52]="openai/gpt-5.2-chat"
  [gemini25pro]="google/gemini-2.5-pro"
  [deepseek32]="deepseek/deepseek-v3.2"
  [qwen3-235b]="qwen/qwen3-235b-a22b-2507"
)
ORDER=(deepseek32 qwen3-235b gemini25pro gpt52 sonnet46)

for tag in "${ORDER[@]}"; do
  echo "==== [$tag] ${M[$tag]} ===="
  $PY tools/bench/bench_models.py --api \
      --base-url "$BASE" --api-key-env ROUTERAI_API_KEY \
      --model "${M[$tag]}" --tag "$tag" \
      --test "$TEST" --out "$OUT/" \
      --max-tokens 800 --temperature 0 --timeout 120 --concurrency 6 \
      || { echo "FAIL $tag"; continue; }
done
echo "PHASE3_DONE"
