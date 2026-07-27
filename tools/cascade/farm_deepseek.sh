#!/bin/bash
# Линия B нонстоп-фарма: судья=DeepSeek (шим :8902) -> тот же Верификатор-8B (:8900).
# Вторая параллельная линия разметки для ДЕФИЦИТНЫХ/исчерпанных классов (d5/d4/b8), пока
# 32B-Стратег (Линия A, farm_forever.sh) тянет остальные 8. Обе копят CONFIRMED параллельно.
#
# Анти-коллапс §0.5 СОХРАНЁН: судья(DeepSeek) ≠ гейт(Qwen-8B) ≠ обучаемый(32B) — 3 семейства.
# Раздельные файлы меток/трейсов (--labels/--traces) + done-set Линии A (--extra-done) =
#   линии не дерутся за файл и не пере-судят одно и то же.
# Троттлинг: DeepSeek = платный API (биллинг deepseek/qwen). Меньше max-per-class и длиннее
#   пауза рестарта, чтобы не жечь бюджет/rate. Верификатор видит ~20% (только vuln) -> обе
#   линии вместе грузят 8B ~10-15% (не захлёбывается).
#
# ТРЕБУЕТ: export ROUTERAI_API_KEY=... (иначе шим откажет на старте).
# Запуск шима (отдельным процессом, рядом с туннелем к clare :8900):
#   ROUTERAI_API_KEY=... py tools/executor/serve_strateg_deepseek.py --port 8902
export HOME="/c/Users/Михаил Соколенко"
export PYTHONIOENCODING=utf-8 PYTHONUTF8=1
cd "$HOME/Desktop/RedTeam" || exit 1
# Ключ RouterAI — из приватного репо через authed gh (тот же паттерн, что overnight_weak.sh).
if [ -z "${ROUTERAI_API_KEY:-}" ]; then
  ROUTERAI_API_KEY=$(gh api repos/mkhlsokolenko-ai/pmhucks/contents/.env --jq '.content' 2>/dev/null \
      | base64 -d 2>/dev/null | grep '^VITE_ROUTER_AI_KEY=' | cut -d= -f2- | tr -d '\r')
  export ROUTERAI_API_KEY
fi
if [ -z "${ROUTERAI_API_KEY:-}" ]; then
  echo "!! ключ RouterAI не получен (репо pmhucks/.env недоступен) — Линия B не стартует."
  exit 1
fi
LABELS_B="data/labeled/recall_pool_labels_deepseek.jsonl"
TRACES_B="data/training/strateg_traces_deepseek.jsonl"
LABELS_A="data/labeled/recall_pool_labels.jsonl"
i=0
while true; do
  i=$((i+1))
  echo "===== [farm-deepseek/B] запуск #$i $(date +%H:%M:%S) ====="
  py tools/cascade/recall_pool.py \
     --max-per-class 500 --max-per-repo 3 --rank --drop-noise \
     --classes d5_sysprompt_leak,d4_insecure_output,b8_sandbox_escape,a3_sqli \
     --strateg-url http://127.0.0.1:8902 \
     --verifier-url http://127.0.0.1:8900 \
     --judge-tag deepseek \
     --labels "$LABELS_B" --traces "$TRACES_B" --extra-done "$LABELS_A"
  rc=$?
  echo "===== [farm-deepseek/B] recall_pool вышел rc=$rc $(date +%H:%M:%S); рестарт через 30с ====="
  sleep 30
done
