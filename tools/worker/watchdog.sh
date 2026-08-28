#!/usr/bin/env bash
# Сторож каскада: раз в CHECK сек проверяет, ЖИВ ли ПРОЦЕСС каждого сервиса (pgrep, НЕ health —
# чтобы не рестартить занятый генерацией single-thread flask). Павший (процесса нет) — поднимает заново.
# Плюс чистит осиротевшие VLLM::EngineCore (ppid=1), которые держат VRAM.
# Запуск (detached): setsid nohup bash tools/worker/watchdog.sh >/root/RedTeam/logs/watchdog.log 2>&1 </dev/null &
set -u
ROOT=/root/RedTeam
VLLM=/root/vllm-env/bin/python
VENV=$ROOT/.venv/bin/python
LOG=$ROOT/logs
CHECK="${WATCHDOG_CHECK:-20}"
export HOME=/root PATH="/usr/local/bin:/root/.local/bin:$PATH"
export VLLM_USE_FLASHINFER_SAMPLER=0
export HOUND_URL=http://127.0.0.1:8902 GEMMA_URL= EXECUTOR_URL=http://127.0.0.1:8904   # классик УБРАН (Гончая v3 покрывает); GEMMA_URL пуст → serve_scan не дёргает мёртвый :8903
export RECALL_ENABLE=1 CODEQL_ENABLE=1 SEMGREP_BIN=$ROOT/.venv/bin/semgrep RULES_DIR=$ROOT/tools/semgrep-rules
export RECALL_MAX_CHUNKS=${RECALL_MAX_CHUNKS:-200}   # SLA-кап больших репо (durable в watchdog-родителе serve_scan)
export GITLEAKS_BIN=/usr/local/bin/gitleaks CODEQL_BIN=/opt/codeql/codeql
[ -f "$ROOT/.easm_secret" ] && . "$ROOT/.easm_secret"   # L2b доркинг: SERPER_KEY/BRAVE_KEY/GOOGLE_CSE_* (не в git)

log(){ echo "$(date +%H:%M:%S) $*"; }

# Авто-раскладка VRAM (как в start_all.sh): под 32ГБ доли выше (util = доля от всей карты).
VRAM_MB=$(nvidia-smi --query-gpu=memory.total --format=csv,noheader,nounits 2>/dev/null | head -1 | tr -dc '0-9')
if [ "${VRAM_MB:-0}" -lt 40000 ]; then AUTO_HOUND_UTIL=0.20; AUTO_EXEC_UTIL=0.58; else AUTO_HOUND_UTIL=0.16; AUTO_EXEC_UTIL=0.42; fi

launch_hound(){ cd $ROOT/tools/cascade; VLLM_GPU_UTIL=${HOUND_UTIL:-$AUTO_HOUND_UTIL} VLLM_MAXLEN=2048 setsid nohup $VLLM serve_hound_vllm.py --port 8902 >"$LOG/hound.log" 2>&1 </dev/null & }
launch_executor(){ cd $ROOT/tools/executor; VLLM_GPU_UTIL=${EXEC_UTIL:-$AUTO_EXEC_UTIL} VLLM_MAXLEN=8192 EXECUTOR_MODE=fewshot EXECUTOR_EAGER=1 setsid nohup $VLLM serve_executor_vllm.py --port 8904 >"$LOG/executor.log" 2>&1 </dev/null & }
launch_scan(){ cd $ROOT/tools/worker; setsid nohup $VENV serve_scan.py >"$LOG/scan.log" 2>&1 </dev/null & }

kill_orphans(){
  for pid in $(pgrep -f "VLLM::EngineCore" 2>/dev/null); do
    [ "$(ps -o ppid= -p "$pid" 2>/dev/null | tr -d ' ')" = "1" ] && { log "kill orphan EngineCore $pid"; kill -9 "$pid" 2>/dev/null; }
  done
}

log ">>> watchdog старт (интервал ${CHECK}с)"
while true; do
  kill_orphans
  pgrep -f "serve_hound_vllm"     >/dev/null || { log "!! Гончая мертва → рестарт";     kill_orphans; launch_hound;     sleep 30; }
  : # classic-детектор ОТКЛЮЧЁН (v3 покрывает классику) — не респавним :8903
  pgrep -f "serve_executor_vllm"  >/dev/null || { log "!! Экзекьютер мёртв → рестарт";   kill_orphans; launch_executor;  sleep 30; }
  pgrep -f "serve_scan.py"        >/dev/null || { log "!! serve_scan мёртв → рестарт";   launch_scan;                    sleep 5; }
  bash "$ROOT/tools/argus/fullsweep.sh" 2>/dev/null   # harvest-свип self-heal (DONE+running guard)
  sleep "$CHECK"
done
