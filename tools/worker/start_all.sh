#!/usr/bin/env bash
# Подъём полного каскада Red-Team на GPU-боксе (A40 46G).
# Порядок и раскладка VRAM: Гончая vLLM(0.16~7G) → Экзекьютер vLLM-AWQ(0.42~19G) → serve_scan (~26ГБ total).
# Идемпотентно: убивает старые процессы по порту, ждёт /health. Логи в /root/RedTeam/logs.
set -u
ROOT=/root/RedTeam
VLLM=/root/vllm-env/bin/python
VENV=$ROOT/.venv/bin/python
LOG=$ROOT/logs; mkdir -p "$LOG"
export HOME=/root
export PATH="/usr/local/bin:/root/.local/bin:$PATH"
export VLLM_USE_FLASHINFER_SAMPLER=0   # без nvcc/JIT: greedy-семплинг нативный (flashinfer требует CUDA-toolkit)
export HOUND_URL=http://127.0.0.1:8902 GEMMA_URL= EXECUTOR_URL=http://127.0.0.1:8904
export RECALL_ENABLE=1 CODEQL_ENABLE=1
export RECALL_MAX_CHUNKS=${RECALL_MAX_CHUNKS:-200}   # SLA-кап: режет хвост больших репо (300→200); tunable
export SEMGREP_BIN=$ROOT/.venv/bin/semgrep
export RULES_DIR=$ROOT/tools/semgrep-rules
export GITLEAKS_BIN=/usr/local/bin/gitleaks
export CODEQL_BIN=/opt/codeql/codeql
[ -f "$ROOT/.easm_secret" ] && . "$ROOT/.easm_secret"   # L2b доркинг: SERPER_KEY/BRAVE_KEY/GOOGLE_CSE_* (не в git)

kill_port(){ local p=$1; local pid; pid=$(ss -lptn "sport = :$p" 2>/dev/null | grep -oP 'pid=\K[0-9]+' | head -1); [ -n "${pid:-}" ] && { echo "kill :$p pid=$pid"; kill -9 "$pid" 2>/dev/null; sleep 1; }; }
wait_health(){ local url=$1 name=$2 tries=${3:-120}; for i in $(seq 1 "$tries"); do curl -sf "$url" >/dev/null 2>&1 && { echo ">>> $name UP"; return 0; }; sleep 3; done; echo "!!! $name TIMEOUT ($url)"; return 1; }

for p in 8902 8904 8910; do kill_port $p; done

# Авто-раскладка VRAM: vLLM util — доля от ВСЕЙ карты, поэтому под 32ГБ и 48ГБ нужны разные доли.
# Каскад ~26-27ГБ абсолютных (Мистраль-24B-AWQ ~19 + Гончая-3B ~7). На 48ГБ доли щедрые (больше KV),
# на 32ГБ ужимаем (Мистраль 0.58*32≈18.6, Гончая 0.20*32≈6.4 → ~25ГБ vLLM + ~3ГБ overhead, запас ~3ГБ).
VRAM_MB=$(nvidia-smi --query-gpu=memory.total --format=csv,noheader,nounits 2>/dev/null | head -1 | tr -dc '0-9')
if [ "${VRAM_MB:-0}" -lt 40000 ]; then
  AUTO_HOUND_UTIL=0.20; AUTO_EXEC_UTIL=0.58   # 32ГБ-класс (RTX 5090 и т.п.)
else
  AUTO_HOUND_UTIL=0.16; AUTO_EXEC_UTIL=0.42   # 48ГБ-класс (RTX 6000 Ada / A40)
fi
echo "=== VRAM ${VRAM_MB}MB → Гончая util=${HOUND_UTIL:-$AUTO_HOUND_UTIL} Экзекьютер util=${EXEC_UTIL:-$AUTO_EXEC_UTIL} ==="

echo "=== [1/3] Гончая vLLM :8902 ==="
cd $ROOT/tools/cascade
VLLM_GPU_UTIL=${HOUND_UTIL:-$AUTO_HOUND_UTIL} VLLM_MAXLEN=2048 setsid $VLLM serve_hound_vllm.py --port 8902 >"$LOG/hound.log" 2>&1 &
wait_health http://127.0.0.1:8902/health "Гончая" 160 || true

echo "=== [2/3] Экзекьютер vLLM-AWQ :8904 ==="
cd $ROOT/tools/executor
VLLM_GPU_UTIL=${EXEC_UTIL:-$AUTO_EXEC_UTIL} VLLM_MAXLEN=8192 EXECUTOR_MODE=fewshot setsid $VLLM serve_executor_vllm.py --port 8904 >"$LOG/executor.log" 2>&1 &
wait_health http://127.0.0.1:8904/health "Экзекьютер" 200 || true

# Классик-детектор (Codestral/Гемма :8903) УБРАН из каскада — Гончая v3 покрывает классику. Не поднимаем.

echo "=== [3/3] serve_scan :8910 ==="
cd $ROOT/tools/worker
setsid $VENV serve_scan.py >"$LOG/scan.log" 2>&1 &
wait_health http://127.0.0.1:8910/health "serve_scan" 60 || true

echo "=== watchdog (автоподнятие павших сервисов + чистка сирот) ==="
pkill -f watchdog.sh 2>/dev/null; sleep 1
setsid nohup bash "$ROOT/tools/worker/watchdog.sh" >"$LOG/watchdog.log" 2>&1 </dev/null &
echo "  watchdog запущен"

echo "=== СТАТУС ==="
for pv in "8902 Гончая" "8904 Экзекьютер" "8910 serve_scan"; do
  set -- $pv; curl -sf http://127.0.0.1:$1/health >/dev/null 2>&1 && echo "  :$1 $2 ✓" || echo "  :$1 $2 ✗"
done
nvidia-smi --query-gpu=memory.used,memory.total --format=csv,noheader
