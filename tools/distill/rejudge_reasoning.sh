#!/usr/bin/env bash
# Red Team AI — ПОЛНЫЙ ПЕРЕСУД 6 🔴 reasoning-классов (после диагностики слепоты 2026-08-02).
# Только классы, прошедшие gate 3% (DeepSeek слеп). Confirm = класс-сильный судья (natural ROUTE).
# Пишет в РЕАЛЬНЫЙ consensus_bank.jsonl. Дедуп vs банка (уже-банкнутые не пересуживаются).
# Ожидаемо ~550 чистых reasoning-позитивов → в merge для retrain Гончая v3.1.3.
set -u
cd "$(dirname "$0")/../.." || exit 1
ENVFILE="/c/Users/Михаил Соколенко/Desktop/pmhucks/.env"
export ROUTERAI_API_KEY="$(grep -iE 'VITE_ROUTER_AI_KEY' "$ENVFILE" | head -1 | cut -d= -f2- | tr -d '"'"'"'\r')"
export PYTHONIOENCODING=utf-8
[ -n "$ROUTERAI_API_KEY" ] || { echo "НЕТ ключа"; exit 1; }
PY=python
V=data/distill/verdicts_deepseek.jsonl

echo "=== ПОЛНЫЙ ПЕРЕСУД 6 REASONING-КЛАССОВ старт ($(wc -l < data/distill/consensus_bank.jsonl) в банке) ==="

# ГРУППА A: ROUTE-wide НЕ deepseek → натуральные спецы, confirm=класс-сильный (c3→gemini, b2→gemini, d4→gpt)
$PY tools/distill/rejoin_negatives.py --verdicts "$V" \
  --classes c3_cloud_misconfig b2_idor d4_insecure_output \
  --out data/distill/rejudge_natural.jsonl
$PY tools/distill/consensus_route.py --candidates data/distill/rejudge_natural.jsonl --tag rejudge_nat --workers 14

# ГРУППА B: ROUTE-wide=deepseek (слепой) → форс non-DS wide=glm, confirm=gpt (класс-сильный, особ. d5 0.88)
$PY tools/distill/rejoin_negatives.py --verdicts "$V" \
  --classes d2_ssrf d5_sysprompt_leak b5_prompt_injection \
  --out data/distill/rejudge_override.jsonl
$PY tools/distill/consensus_route.py --candidates data/distill/rejudge_override.jsonl --tag rejudge_ovr --workers 14 \
  --wide z-ai/glm-5 --confirm openai/gpt-5.2-chat

echo "=== ПЕРЕСУД ГОТОВ ==="
$PY -c "print('БАНК теперь:', sum(1 for _ in open('data/distill/consensus_bank.jsonl',encoding='utf-8')))"