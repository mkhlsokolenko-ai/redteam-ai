#!/usr/bin/env bash
# From-base surface-трейн Гончей на ЧИСТОМ корпусе (surface_clean_train/val). Запускается ДЕТАЧЕМ на
# арендном боксе. НЕ argus_cycle (тот под долив) — прямой train_hound_surface.py, свежий LoRA.
# env: HOUND_BASE (3B/7B), EPOCHS, LORA_R, LORA_ALPHA, OUT.
set -euo pipefail
ROOT=/root/RedTeam
cd "$ROOT"
HOUND_BASE="${HOUND_BASE:-Qwen/Qwen2.5-Coder-3B-Instruct}"
EPOCHS="${EPOCHS:-3}"; LORA_R="${LORA_R:-16}"; LORA_ALPHA="${LORA_ALPHA:-32}"
OUT="${OUT:-data/models/hound-clean-3b}"
# CRLF-защита: env, залитый с Windows через ssh-stdin, тащит \r → HF-repo-id/пути ломаются.
HOUND_BASE="${HOUND_BASE//$'\r'/}"; EPOCHS="${EPOCHS//$'\r'/}"; LORA_R="${LORA_R//$'\r'/}"
LORA_ALPHA="${LORA_ALPHA//$'\r'/}"; OUT="${OUT//$'\r'/}"
say(){ echo "[remote $(date +%H:%M:%S)] $*"; }
mkdir -p logs data/models

# ---------- venv (uv + py3.12 + torch cu128 + peft/trl) — рецепт из train_remote.sh ----------
VENV="$ROOT/.venv-train"
if [ ! -x "$VENV/bin/python" ]; then
  say "venv setup"
  [ -x /root/.local/bin/uv ] || curl -LsSf https://astral.sh/uv/install.sh | sh
  export PATH="/root/.local/bin:$PATH"
  uv python install 3.12
  uv venv --python 3.12 "$VENV"
  VIRTUAL_ENV="$VENV" uv pip install torch==2.11.0 --torch-backend=cu128
  VIRTUAL_ENV="$VENV" uv pip install \
    "transformers==5.15.0" "accelerate==1.14.0" "peft==0.20.0" "trl==0.28.0" \
    "datasets==4.6.0" "bitsandbytes==0.50.0" "sentencepiece==0.2.2" "protobuf==7.35.1"
fi
PY="$VENV/bin/python"
"$PY" -c "import torch;assert torch.cuda.is_available();print('venv OK',torch.__version__)" || { echo "venv FAIL"; exit 1; }

# ---------- from-base трейн (свежий LoRA — БЕЗ --resume-adapter) ----------
say "train from-base $HOUND_BASE epochs=$EPOCHS r=$LORA_R alpha=$LORA_ALPHA → $OUT"
TRAIN_FILE="${TRAIN_FILE:-data/training/surface_clean_train.jsonl}"
VAL_FILE="${VAL_FILE:-data/training/surface_clean_val.jsonl}"
TRAIN_FILE="${TRAIN_FILE//$'\r'/}"; VAL_FILE="${VAL_FILE//$'\r'/}"
HOUND_BASE="$HOUND_BASE" "$PY" tools/training/train_hound_surface.py \
  --train "$TRAIN_FILE" \
  --val   "$VAL_FILE" \
  --epochs "$EPOCHS" --lora-r "$LORA_R" --lora-alpha "$LORA_ALPHA" \
  --out "$OUT" --eval-out "${OUT}-eval.json" 2>&1 | tee "logs/train_$(basename "$OUT").log"

touch "${OUT}.DONE"
say "ГОТОВО → $OUT (адаптер + ${OUT}-eval.json)"
tail -40 "${OUT}-eval.json" 2>/dev/null || true
