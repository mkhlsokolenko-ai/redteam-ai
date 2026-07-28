#!/usr/bin/env bash
# Гончая-v3 — обучение surface-LoRA на боксе. Гейтит наличие/свежесть данных, потом train+eval.
# Предпосылка: setup_hound_box.sh отработал (venv ~/rt), а data/training/surface_{train,val}.jsonl
# лежат относительно корня репо (тренер читает именно data/training/, путь уже поправлен).
#
# Использование (из корня репо на боксе):
#   bash tools/training/run_hound_train.sh
set -euo pipefail

VENV="${VENV:-$HOME/rt}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

TR="data/training/surface_train.jsonl"
VA="data/training/surface_val.jsonl"

# --- гейт данных: существуют, непусты, содержат b8 (иначе это старый Jul-24 датасет) ---
for f in "$TR" "$VA"; do
  [ -s "$f" ] || { echo "[train] !! нет/пусто: $f — сначала пересобери build_surface_dataset.py и скопируй сюда"; exit 1; }
done
if ! grep -q "b8_sandbox_escape" "$TR"; then
  echo "[train] !! в $TR нет b8_sandbox_escape — это СТАРЫЙ датасет (до 07-27). Пересобери и перекопируй."; exit 1
fi
echo "[train] данные ок: train=$(wc -l < "$TR") val=$(wc -l < "$VA") строк; b8 присутствует."

# --- обучение (bf16 LoRA, 2 эпохи; на L4 ~ несколько часов, на A6000/4090 быстрее) ---
echo "[train] старт: $VENV/bin/python tools/training/train_hound_surface.py"
"$VENV/bin/python" tools/training/train_hound_surface.py

echo "[train] ГОТОВО. Адаптер: hound-surface-adapter/  метрики: eval-surface.json"
echo "[train] Забери адаптер на clare: scp -r hound-surface-adapter root@<clare>:/root/hound-surface-adapter"
