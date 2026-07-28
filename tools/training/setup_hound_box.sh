#!/usr/bin/env bash
# Гончая-v3 — подготовка стека на арендованном 24GB bf16-боксе (L4/A10/4090/A6000; НЕ T4).
# Идемпотентно: повторный запуск не ломает venv. Ставит ~/rt (тот же путь, что серверные скрипты).
#
# Использование на боксе:
#   bash setup_hound_box.sh            # CUDA 12.1 колёса по умолчанию
#   CU=cu124 bash setup_hound_box.sh   # если драйвер новее — cu124
set -euo pipefail

VENV="${VENV:-$HOME/rt}"
CU="${CU:-cu121}"            # cu121 | cu124 — под версию драйвера бокса (nvidia-smi)
HERE="$(cd "$(dirname "$0")" && pwd)"

echo "[setup] python: $(python3 --version)"
echo "[setup] GPU:"; nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv,noheader || {
  echo "[setup] !! nvidia-smi нет — это не GPU-бокс, прерываю"; exit 1; }

# bf16-гейт: T4 (Tesla T4) не тянет bf16 tensor-cores → предупредить.
if nvidia-smi --query-gpu=name --format=csv,noheader | grep -qi "T4"; then
  echo "[setup] !! ВНИМАНИЕ: обнаружена T4 — bf16 не поддерживается аппаратно, обучение будет медленным/сломается."
  echo "[setup]    Нужен L4/A10/4090/A6000. Прерываю (сними комментарий ниже чтобы форсить)."
  exit 1
fi

# Свежий Debian/Ubuntu часто без ensurepip → venv не создастся. Ставим пакет заранее.
if ! python3 -c "import ensurepip" 2>/dev/null; then
  echo "[setup] ensurepip нет — apt install python3-venv/pip..."
  PYV="$(python3 -c 'import sys;print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
  apt-get update -y && apt-get install -y "python${PYV}-venv" python3-pip || {
    echo "[setup] !! apt install python${PYV}-venv не удался — поставь вручную"; exit 1; }
fi

rm -rf "$VENV"          # пересоздаём чисто (прошлый мог быть битым без pip)
python3 -m venv "$VENV"
"$VENV/bin/pip" install --upgrade pip wheel

echo "[setup] torch + CUDA ($CU)..."
"$VENV/bin/pip" install torch --index-url "https://download.pytorch.org/whl/$CU"

echo "[setup] остальной стек (pinned)..."
"$VENV/bin/pip" install -r "$HERE/requirements-hound.txt"

echo "[setup] проверка bf16-доступности..."
"$VENV/bin/python" - <<'PY'
import torch
assert torch.cuda.is_available(), "CUDA не видна из torch"
name = torch.cuda.get_device_name(0)
bf16 = torch.cuda.is_bf16_supported()
print(f"  device={name}  bf16_supported={bf16}  vram={torch.cuda.get_device_properties(0).total_memory/1e9:.1f}GB")
assert bf16, "bf16 не поддерживается этой картой — нужен L4/A10/4090/A6000"
print("  OK: стек готов")
PY

echo "[setup] ГОТОВО. Дальше: положи data/training/surface_{train,val}.jsonl рядом и запусти run_hound_train.sh"
