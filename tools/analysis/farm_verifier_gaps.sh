#!/usr/bin/env bash
# Red Team AI — задача #28: закрытие 6 пробелов Верификатора (17/17).
# ПОДГОТОВЛЕНО, НО НЕ ЗАПУСКАЕТСЯ автоматически: Слой 2 ходит в deepseek (routerai.ru) ->
# нужен ROUTERAI_API_KEY и юзер В СЕТИ. Запускать вручную: bash tools/analysis/farm_verifier_gaps.sh
#
# Что делает:
#   1) Слой 1 (gold, execution-verified) — генерит runnable-апы b5/b8 (побег песочницы + инъекция).
#      Дальше их прогоняет Экзекьютер (batch_poc.py) в Docker НА БОКСЕ -> verified_poc.jsonl.
#   2) Слой 2 (real) — фармит K1/K2-bundle из GitHub-пула для 5 классов и метит их deepseek-Стратегом
#      (независимо от Qwen-8B-ученика, анти-коллапс §0.5). НЕ opus/claude/gpt.
set -euo pipefail
cd "$(dirname "$0")/../.."

# Ключ RouterAI — из приватного репо через authed gh (тот же VITE_ROUTER_AI_KEY, что farm_deepseek.sh).
if [ -z "${ROUTERAI_API_KEY:-}" ]; then
  ROUTERAI_API_KEY=$(gh api repos/mkhlsokolenko-ai/pmhucks/contents/.env --jq '.content' 2>/dev/null \
      | base64 -d 2>/dev/null | grep '^VITE_ROUTER_AI_KEY=' | cut -d= -f2- | tr -d '\r')
  export ROUTERAI_API_KEY
fi
if [[ -z "${ROUTERAI_API_KEY:-}" ]]; then
  echo "НЕ достал VITE_ROUTER_AI_KEY (нужен gh auth + сеть) -> Слой 2 пропущу, соберу только Слой 1."
fi

echo "=== Слой 1 (gold): gen-апы b5/b8 -> для Экзекьютера на боксе ==="
python tools/synthetic/runnable/gen_apps.py \
  --only b5_prompt_injection,b8_sandbox_escape --variants 8

if [[ -n "${ROUTERAI_API_KEY:-}" ]]; then
  echo "=== Слой 2 (real): фарм 5 классов через deepseek (routerai) ==="
  # classic-пробелы + b5 (по правке юзера). b8 сюда НЕ входит (только Слой 1).
  python tools/analysis/build_layer2.py \
    --classes a5_cmdi,b1_missing_rls,b3_service_role_client,c3_cloud_misconfig,b5_prompt_injection \
    --per-class 40 --workers 5 \
    --out data/labeled/layer2_gaps.jsonl
  echo "-> data/labeled/layer2_gaps.jsonl"
else
  echo "(Слой 2 пропущен — нет ключа.)"
fi
echo "Готово. Далее: (бокс) Экзекьютер прогоняет gen-апы -> verified_poc.jsonl;"
echo "затем build_verifier_corpus.py собирает корпус 17/17 -> QLoRA после Гончей."
