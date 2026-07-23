#!/usr/bin/env bash
# Red Team AI — ночной автономный сбор слабых классов (a3/a5/d2/c2/d4/d5).
# source(weak) → scrape → RouterAI-триаж по слабым классам. Резюмируемо.
# Запуск (локально, в фоне):  bash tools/scraping/overnight_weak.sh
set -u
cd "$(dirname "$0")/../.."
echo "=== OVERNIGHT WEAK $(date) ==="

echo "--- [1/3] weak-сорсинг (GitHub фингерпринты) ---"
py tools/sourcing/source_candidates.py --track weak 2>&1 | tail -5

echo "--- [2/3] скрейп weak-кандидатов ---"
py tools/scraping/scrape_repos.py --candidates data/candidates/candidates-weak-scored.csv \
   --label weak --verdicts MARGINAL,WEAK --limit 300 2>&1 | tail -4

echo "--- [3/3] RouterAI-триаж слабых классов ---"
KEY=$(gh api repos/mkhlsokolenko-ai/pmhucks/contents/.env --jq '.content' 2>/dev/null \
      | base64 -d 2>/dev/null | grep '^VITE_ROUTER_AI_KEY=' | cut -d= -f2- | tr -d '\r')
export ROUTERAI_API_KEY="$KEY" ROUTERAI_BASE_URL="https://routerai.ru/api/v1" \
       ROUTERAI_MODEL="deepseek/deepseek-chat"
for cls in a3 a5 d2 c2 d4 d5; do
  echo "=== triage $cls ==="
  py tools/analysis/triage_runner.py --class "$cls" --limit 400 --max-per-repo 5
done

echo "=== OVERNIGHT DONE $(date) ==="
