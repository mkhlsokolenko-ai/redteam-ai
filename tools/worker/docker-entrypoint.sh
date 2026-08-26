#!/usr/bin/env bash
# Entrypoint образа redteam-cascade: домержить Гончую (нужен GPU) → поднять каскад → держать контейнер живым.
set -u
ROOT=/root/RedTeam
export PATH="/root/.local/bin:/usr/local/bin:$PATH"

# Гончая: мерж прод v3final (hound-v3final-3b → Qwen-3B → hound-merged-v3); GPU нет при сборке → на первом старте, идемпотентно
if [ ! -f "$ROOT/data/models/hound-merged-v3/model.safetensors" ]; then
  echo ">>> мерж Гончей (прод v3final: hound-v3final-3b → Qwen-3B)…"
  "$ROOT/.venv/bin/python" "$ROOT/tools/cascade/merge_hound.py" || { echo "!! мерж упал"; exit 1; }
fi

echo ">>> старт каскада…"
bash "$ROOT/tools/worker/start_all.sh"

# start_all уходит в фон (setsid); держим PID 1 живым и стримим логи
echo ">>> каскад поднят; стримлю логи (Ctrl-C для остановки контейнера)"
touch "$ROOT/logs/scan.log"
exec tail -F "$ROOT/logs"/*.log
