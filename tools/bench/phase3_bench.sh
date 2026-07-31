#!/usr/bin/env bash
# Red Team AI — Фаза 3: кросс-модельный бенч на ТОМ ЖЕ held-out (задача #26).
# Фронтир-модели zero-shot через RouterAI, тот же SYS_PROMPT (17 классов), тот же
# скоринг что и наш каскад → честная планка «имеет ли решение право на жизнь».
# Резюмируемо: {tag}.raw.jsonl кэширует ответы, повторный запуск не переспрашивает.
set -u
cd "$(dirname "$0")/../.." || exit 1
PY=python
TEST=data/bench/heldout_ALL.bench.jsonl
OUT=data/bench/models
BASE=https://routerai.ru/api/v1
ENVFILE="/c/Users/Михаил Соколенко/Desktop/pmhucks/.env"

export ROUTERAI_API_KEY="$(grep -iE 'VITE_ROUTER_AI_KEY' "$ENVFILE" | head -1 | cut -d= -f2- | tr -d '"'"'"'\r')"
[ -n "$ROUTERAI_API_KEY" ] || { echo "НЕТ ключа RouterAI"; exit 1; }
echo "key len=${#ROUTERAI_API_KEY}"

# tag -> model id (фронтир по лабам, instruct/chat варианты = ограниченный вывод)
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
