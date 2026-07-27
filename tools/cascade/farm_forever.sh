#!/bin/bash
# Нонстоп-фарм через clare (Стратег :8901 + Верификатор :8900, туннель самолечащийся).
# recall_pool.py резюмируемый: при обрыве туннеля/краше перезапускаемся и продолжаем
# с места (load_done по (repo,file,class)). Цель: догнать 200-300 подтверждённых меток.
export HOME="/c/Users/Михаил Соколенко"
export PYTHONIOENCODING=utf-8 PYTHONUTF8=1
cd "$HOME/Desktop/RedTeam" || exit 1
i=0
while true; do
  i=$((i+1))
  echo "===== [farm-forever] запуск #$i $(date +%H:%M:%S) ====="
  py tools/cascade/recall_pool.py \
     --max-per-class 1500 --max-per-repo 4 --rank --drop-noise \
     --classes d5_sysprompt_leak,d4_insecure_output,a3_sqli,c2_vector_egress,c1_embed_egress,b7_agent_tools,c5_public_share,d3_rag_ingest,b2_idor,d2_ssrf,b8_sandbox_escape \
     --strateg-url http://127.0.0.1:8901 \
     --verifier-url http://127.0.0.1:8900
  rc=$?
  echo "===== [farm-forever] recall_pool вышел rc=$rc $(date +%H:%M:%S); рестарт через 15с ====="
  sleep 15
done
