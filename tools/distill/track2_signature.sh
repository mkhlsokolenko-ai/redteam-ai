#!/usr/bin/env bash
# Red Team AI — TRACK 2: signature-продакшн из weak2 через ДЕШЁВЫЕ КОД-СУДЬИ (директива юзера).
# Signature 🟢 у слепого судьи (диагностика) → пул пересуда пуст → берём СВЕЖИЕ кандидаты:
# weak2 → signature-детекторы (coverage_scan) → код-судьи консенсус (a3/a5/b2c/b3 = код-пары,
# ROUTE обновлён: qwen-coder/codestral/mistral, НИ GPT/Sonnet). Высокая точность = 2 согласны.
# Цель: добить signature до паритета с SAST (суперсет-игра). Пишет в РЕАЛЬНЫЙ банк.
set -u
cd "$(dirname "$0")/../.." || exit 1
ENVFILE="/c/Users/Михаил Соколенко/Desktop/pmhucks/.env"
export ROUTERAI_API_KEY="$(grep -iE 'VITE_ROUTER_AI_KEY' "$ENVFILE" | head -1 | cut -d= -f2- | tr -d '"'"'"'\r')"
export PYTHONIOENCODING=utf-8
[ -n "$ROUTERAI_API_KEY" ] || { echo "НЕТ ключа"; exit 1; }
PY=python

echo "=== TRACK 2 signature-продакшн старт ($(wc -l < data/distill/consensus_bank.jsonl) в банке) ==="

# 1. кандидаты из weak2 через signature-детекторы (CPU)
$PY tools/distill/gen_signature_candidates.py \
   --pool data/scraped/files-weak2fresh.jsonl \
   --classes a3_sqli a5_cmdi b2c_route_no_auth b3_service_role_client \
   --cap 1500 --out data/distill/sig_candidates.jsonl

# 2. КОД-судьи консенсус (natural ROUTE — signature-классы все код-пары после правки)
$PY tools/distill/consensus_route.py \
   --candidates data/distill/sig_candidates.jsonl --tag track2_sig --workers 14

echo "=== TRACK 2 ГОТОВ ==="
$PY -c "print('БАНК теперь:', sum(1 for _ in open('data/distill/consensus_bank.jsonl',encoding='utf-8')))"
