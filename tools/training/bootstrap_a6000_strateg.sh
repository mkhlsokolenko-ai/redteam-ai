#!/usr/bin/env bash
# Red Team AI — one-shot bootstrap дообучения Стратега-32B (QLoRA) на арендованном A6000-боксе.
#
# Запускать ИЗ корня репозитория на боксе (репо + корпус data/training/strateg_*.jsonl должны быть на месте):
#   bash tools/training/bootstrap_a6000_strateg.sh
#
# Что делает:
#   1) sanity: GPU, диск (нужно ~80GB под bf16-базу 65GB + чекпоинты + адаптер), корпус на месте;
#   2) venv .venv-train + torch(CUDA) + tools/training/requirements-strateg.txt;
#   3) ПРЕД-скачивание Qwen/Qwen3-32B (65GB) — падение диска/сети всплывёт ДО обучения;
#   4) запуск train_strateg_qlora.py ДЕТАЧЕД под nohup → обучение переживёт разрыв ssh
#      («без участия локальной машины»); печатает PID + как мониторить.
#
# Адаптер на выходе: data/models/strateg-32b-adapter/  (+ eval-strateg.json).
set -euo pipefail

MODEL="${MODEL:-Qwen/Qwen3-32B}"
OUT="${OUT:-data/models/strateg-32b-adapter}"
EPOCHS="${EPOCHS:-2}"
MAXLEN="${MAXLEN:-4096}"
BITS="${BITS:-8}"          # Стратег: 8-bit int8 (точнее); поставь BITS=4 для nf4-QLoRA на мелком GPU
VENV="${VENV:-.venv-train}"
LOG="${LOG:-train-strateg.log}"
# CUDA-индекс для torch: cu121 по умолчанию; переопредели TORCH_INDEX под драйвер бокса.
TORCH_INDEX="${TORCH_INDEX:-https://download.pytorch.org/whl/cu121}"

say(){ printf '\n\033[1;36m[bootstrap] %s\033[0m\n' "$*"; }
die(){ printf '\n\033[1;31m[FATAL] %s\033[0m\n' "$*" >&2; exit 1; }

# --- 0. sanity --------------------------------------------------------------
[ -f tools/training/train_strateg_qlora.py ] || die "запусти из КОРНЯ репо (нет tools/training/train_strateg_qlora.py)"
[ -f data/training/strateg_train.jsonl ]     || die "нет корпуса data/training/strateg_train.jsonl — сначала build_strateg_corpus.py локально и залей на бокс"
command -v nvidia-smi >/dev/null || die "нет nvidia-smi — это не GPU-бокс"

say "GPU:"; nvidia-smi --query-gpu=name,memory.total,memory.free --format=csv,noheader
FREE_G=$(df -PBG . | awk 'NR==2{gsub("G","",$4);print $4}')
say "свободно на диске: ${FREE_G}G (нужно ~80G под базу 65G + чекпоинты)"
[ "${FREE_G:-0}" -ge 80 ] || die "мало диска (${FREE_G}G < 80G): расширь том или смонтируй кэш HF на большой диск (HF_HOME)"
say "корпус: $(wc -l < data/training/strateg_train.jsonl) train / $(wc -l < data/training/strateg_val.jsonl) val"

# --- 1. venv + deps ---------------------------------------------------------
say "venv $VENV + зависимости"
python3 -m venv "$VENV"
# shellcheck disable=SC1090
source "$VENV/bin/activate"
pip install -q --upgrade pip
say "torch (CUDA) с $TORCH_INDEX"
pip install -q torch --index-url "$TORCH_INDEX"
pip install -q -r tools/training/requirements-strateg.txt
python -c "import torch;assert torch.cuda.is_available(),'CUDA не видна из torch';print('torch',torch.__version__,'CUDA ok',torch.cuda.get_device_name(0))" || die "torch не видит CUDA"

# --- 2. пред-скачивание базы (падение всплывёт до обучения) ------------------
export HF_HUB_ENABLE_HF_TRANSFER=1
say "пред-скачивание базы $MODEL (~65GB, hf_transfer)…"
python -c "from huggingface_hub import snapshot_download;snapshot_download('$MODEL',allow_patterns=['*.safetensors','*.json','*.txt','tokenizer*','*.model'])" \
  || die "не скачалась база $MODEL (диск/сеть/gated?)"

# --- 3. запуск обучения ДЕТАЧЕД --------------------------------------------
say "старт QLoRA детачед под nohup → $LOG"
mkdir -p "$(dirname "$OUT")"
nohup python tools/training/train_strateg_qlora.py \
    --model "$MODEL" --epochs "$EPOCHS" --max-length "$MAXLEN" --bits "$BITS" --out "$OUT" \
    > "$LOG" 2>&1 &
PID=$!
echo "$PID" > .train-strateg.pid
sleep 3
say "обучение идёт: PID $PID (сохранён в .train-strateg.pid)"
cat <<EOF

  Мониторинг (можно отключать ssh — процесс переживёт):
    tail -f $LOG
    ps -p $PID                 # жив ли
    nvidia-smi                 # загрузка GPU
  Готово, когда в логе появится:  === адаптер сохранён: $OUT ===  и блок EVAL.
  Забрать адаптер на локалку:     scp -r <box>:$(pwd)/$OUT ./data/models/
EOF
