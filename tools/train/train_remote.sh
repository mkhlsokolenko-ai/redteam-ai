#!/usr/bin/env bash
# ==========================================================================
# 🧠👁 Red-Team — ДООБУЧЕНИЕ ГОНЧЕЙ на арендном трейн-боксе (вызывается auto_rent_train).
# Голый Vast-бокс (base-CUDA, без венва) → обученный+прогейченный адаптер за один прогон.
#
# Что делает (идемпотентно, можно перезапускать):
#   1) training-venv с нуля (uv + py3.12 + torch cu128 + transformers/peft/trl/datasets)
#   2) PULL durable-меток с app-tier: GET /internal/harvest-seed/export → confirmed_seeds.jsonl
#   3) argus_cycle: GATHER(+per-class cap) → MERGE → RETRAIN → EVAL-ГЕЙТ → PROMOTE
#      (Мутант ПРОПУЩЕН — на трейн-боксе нет Экзекьютера :8904; цикл идёт на Аргус-сидах)
#   4) отчёт → data/argus/cycle/last_report.json (читает auto_rent_train для Telegram)
#
# Секрет стока: из /root/RedTeam/.easm_secret (если провижен new-box.sh) ИЛИ из env
#   HARVEST_SINK_URL / HARVEST_SINK_SECRET (auto_rent_train прокидывает). Пусто → ошибка.
# Настройки цикла (env): CAP_PER_CLASS=40  MIN_NEW=40  EPOCHS=2  PROMOTE=1  HOUND_BASE=...
# ==========================================================================
set -euo pipefail
export HOME=/root
export DEBIAN_FRONTEND=noninteractive
export PATH="/root/.local/bin:/usr/local/bin:$PATH"
export HF_HUB_DISABLE_XET=1 HF_HUB_ENABLE_HF_TRANSFER=0    # Xet флакает — классическая скачка
export PYTORCH_CUDA_ALLOC_CONF=expandable_segments:True    # против фрагментации VRAM (OOM на 24-32GB)
export HOUND_BASE="${HOUND_BASE:-Qwen/Qwen2.5-Coder-3B-Instruct}"
ROOT="${ROOT:-/root/RedTeam}"
cd "$ROOT"
say(){ echo -e "\n=== $* ==="; }
die(){ echo "!! ОШИБКА: $*" >&2; exit 1; }

# --- секрет стока: файл или env ---
[ -f "$ROOT/.easm_secret" ] && . "$ROOT/.easm_secret"
SINK_URL="${HARVEST_SINK_URL:-https://red-team.tech/internal/harvest-seed}"
SINK_SEC="${HARVEST_SINK_SECRET:-}"

CAP_PER_CLASS="${CAP_PER_CLASS:-40}"
MIN_NEW="${MIN_NEW:-40}"
MIN_WEAK_NEW="${MIN_WEAK_NEW:-0}"      # не ретрейнить, пока слабые классы не набрали N новых (0=выкл)
EPOCHS="${EPOCHS:-2}"
PROMOTE="${PROMOTE:-1}"          # 1 → реально выкатить если прошёл гейт; 0 → dry-run гейта
LR="${LR:-2e-4}"                        # долив с прод-адаптера → ниже (5e-5)
ONLY_CLASSES="${ONLY_CLASSES:-}"        # ДОЛИВ: whitelist классов harvest (пусто=все)
RESUME_ADAPTER="${RESUME_ADAPTER:-}"    # ДОЛИВ: дообучить этот адаптер (пусто=свежий LoRA)
CAP_OVERRIDES="${CAP_OVERRIDES:-}"      # курация: 'd3_rag_ingest=12,b8_sandbox_escape=10'
REBENCH_7B="${REBENCH_7B:-0}"           # 1 → пере-бенч существующего 7B vs прод на held-out
CONF="$ROOT/data/argus/confirmed_seeds.jsonl"
mkdir -p "$ROOT/data/argus/cycle" "$ROOT/logs"

# ---------- 1. training-venv (идемпотентно) ----------
say "1/4 training-venv (uv + py3.12 + torch/peft/trl)"
VENV="$ROOT/.venv-train"
if [ ! -x "$VENV/bin/python" ]; then
  [ -x /root/.local/bin/uv ] || curl -LsSf https://astral.sh/uv/install.sh | sh
  uv python install 3.12
  uv venv --python 3.12 "$VENV"
  VIRTUAL_ENV="$VENV" uv pip install torch==2.11.0 --torch-backend=cu128
  VIRTUAL_ENV="$VENV" uv pip install \
    "transformers==5.15.0" "accelerate==1.14.0" "peft==0.20.0" "trl==0.28.0" \
    "datasets==4.6.0" "bitsandbytes==0.50.0" "sentencepiece==0.2.2" "protobuf==7.35.1"
fi
PY="$VENV/bin/python"
"$PY" -c "import torch,trl,datasets,peft;assert torch.cuda.is_available();print('train-venv OK', torch.__version__)" \
  || die "training-venv не поднялся (torch/cuda)"

# ---------- 2. метки: предпочитаем ЗАЛИТЫЙ файл (бокс в сеть не ходит), иначе тянем ----------
say "2/4 durable-метки"
if [ -s "$CONF" ]; then
  echo "  используем залитый $(basename "$CONF") ($(wc -l < "$CONF") меток) — egress бокса не нужен"
elif [ -n "$SINK_SEC" ]; then
  echo "  локального файла нет → тяну с $SINK_URL/export"
  curl -sf -H "X-Sink-Secret: $SINK_SEC" "$SINK_URL/export" -o "$CONF" \
    -w "  http=%{http_code} size=%{size_download}b\n" \
    && echo "  выгружено $(wc -l < "$CONF") меток" \
    || die "export не удался (http-код выше; секрет/сеть бокса)"
else
  die "нет залитых меток и нет HARVEST_SINK_SECRET — нечем учить"
fi
[ -s "$CONF" ] || die "метки пусты"

# ---------- 2.5 опц. пере-бенч 7B vs прод на held-out (settle 7B-вопрос под текущей метрикой) ----------
HELD="$ROOT/data/bench/heldout_ALL.bench.jsonl"
if [ "$REBENCH_7B" = "1" ] && [ -d "$ROOT/data/models/hound-surface-adapter-7b" ]; then
  say "2.5 re-bench 7B ↔ прод (held-out)"
  "$PY" tools/bench/bench_hound.py --adapter data/models/hound-surface-adapter-7b --eval "$HELD" --tag v7b_heldout --out data/argus/cycle/bench_7b_heldout.json 2>&1 | tail -1 || true
  "$PY" tools/bench/bench_hound.py --adapter data/models/hound-surface-adapter-v312ds --eval "$HELD" --tag prod --out data/argus/cycle/bench_prod_heldout.json 2>&1 | tail -1 || true
  "$PY" tools/bench/bench_hound.py --compare data/argus/cycle/bench_prod_heldout.json data/argus/cycle/bench_7b_heldout.json > data/argus/cycle/compare_7b_vs_prod.txt 2>&1 || true
  echo "  7B-сравнение → data/argus/cycle/compare_7b_vs_prod.txt"
fi

# ---------- 3+4. цикл train→gate→promote + отчёт ----------
say "3/4 argus_cycle (cap=$CAP_PER_CLASS min_new=$MIN_NEW epochs=$EPOCHS lr=$LR promote=$PROMOTE only=${ONLY_CLASSES:-—} resume=${RESUME_ADAPTER:-—})"
PROMOTE_FLAG=""; [ "$PROMOTE" = "1" ] && PROMOTE_FLAG="--promote"
EXTRA=""
[ -n "$ONLY_CLASSES" ]   && EXTRA="$EXTRA --only-classes $ONLY_CLASSES"
[ -n "$RESUME_ADAPTER" ] && EXTRA="$EXTRA --resume-adapter $RESUME_ADAPTER"
[ -n "$CAP_OVERRIDES" ]  && EXTRA="$EXTRA --cap-overrides $CAP_OVERRIDES"
HOUND_BASE="$HOUND_BASE" "$PY" tools/argus/argus_cycle.py \
  --confirmed "$CONF" \
  --heldout "$HELD" \
  --prod-adapter "$ROOT/data/models/hound-surface-adapter-v312ds" \
  --base-train "$ROOT/data/training/surface_train.jsonl" \
  --base-val   "$ROOT/data/training/surface_val.jsonl" \
  --cap-per-class "$CAP_PER_CLASS" --min-new "$MIN_NEW" --min-weak-new "$MIN_WEAK_NEW" \
  --epochs "$EPOCHS" --lr "$LR" $EXTRA $PROMOTE_FLAG \
  2>&1 | tee "$ROOT/logs/train_remote.log"

say "4/4 отчёт"
cat "$ROOT/data/argus/cycle/last_report.json" 2>/dev/null || echo '{"promoted": false, "error": "no report"}'
