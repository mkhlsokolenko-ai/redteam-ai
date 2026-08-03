#!/usr/bin/env bash
# Red Team AI — ЗАВЕРШЕНИЕ SUPPLY одной цепью (после основного пересуда):
#   1) RECOVERY — повторный прогон rejudge_reasoning.sh: sonnet_label резюмит по sha, ошибочные
#      (что упали в spend-cap-окно RouterAI, ~354+) НЕ записаны → ретраятся; успешные скипаются.
#      Ретрай по ВСЕМ классам с ошибками (c3 18 + d2/d5/b5). Пишет в банк (union-дедуп).
#   2) TRACK 2 — signature-продакшн из weak2 дешёвыми код-судьями.
# После обоих → ПОЛНЫЙ ПУЛ. Требует живого баланса RouterAI (пополнен).
set -u
cd "$(dirname "$0")/../.." || exit 1

echo "=== [1/2] RECOVERY ошибочных (resume-retry по всем классам) ==="
bash tools/distill/rejudge_reasoning.sh

echo ""
echo "=== [2/2] TRACK 2 signature-продакшн ==="
bash tools/distill/track2_signature.sh

echo ""
echo "=== SUPPLY ПОЛНОСТЬЮ ГОТОВ ==="
python -c "print('БАНК ФИНАЛ:', sum(1 for _ in open('data/distill/consensus_bank.jsonl',encoding='utf-8')))"
