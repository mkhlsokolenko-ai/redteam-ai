#!/bin/bash
# ---------------------------------------------------------------------------
# Red Team AI — самолечащийся таргет-скрап дефицитных классов Гончей.
#
# Запрос юзера (2026-07-29): «локально с восстановлением чтобы я мог гасить
# сессию и она самолечилась после обрыва» + «сделай 3 воркера» (проц слабый)
# + «добавить c3 и те кто просаживаются (хвост) — добираем всё что можем».
#
# КЛЮЧЕВОЙ ФАКТ (проверено): билдер корпуса globs files*.jsonl → старые
# *fresh-шарды (b8/weak/d5 от 27-28.07) УЖЕ в корпусе v3.1, и b8=0.20/d5=0.375
# всё равно голодают. Пере-скрап тех же топ-70 → дедуп билдера → 0 новых уник.
# Поэтому для уже-скрапленных треков НЫРЯЕМ ГЛУБЖЕ (offset за топ-70): CSV
# огромные (b8=927, weak=1075, d5=581), сотни кандидатов ни разу не скрапились.
#
# АРХИТЕКТУРА:
#   Фаза 1 (СОРСИНГ, gh-search) — СЕРИЙНО (rate-limit общий на токен).
#     resume: трек с готовым CSV пропускается (реально сорсится только c3 — новый).
#   Фаза 2 (СКРАП, git clone) — ПАРАЛЛЕЛЬНО 3 (батчами). Клоны не жрут gh-квоту.
#     resume: трек с готовым непустым шардом пропускается; оборванный (шард не
#     записан, т.к. пишется .tmp→replace только в конце) переделывается целиком.
#   Супервизор: раунды с паузой 30с, пока все шарды не готовы (лимит 8 попыток).
#
# КОНФИГ ТРЕКОВ (csv | label | offset | limit):
#   c3   — НОВЫЙ трек (S3/IAM/Azure misconfig), свежий топ.  offset 0,  limit 70
#   b3   — CSV есть, fresh-шарда нет, свежий топ.            offset 0,  limit 70
#   b8   — топ-70 уже в корпусе, ныряем глубже.              offset 70, limit 100
#   weak — a3/a5/d2/d4/d5 хвост, топ-70 в корпусе, глубже.   offset 70, limit 100
#   d5   — топ-70 в корпусе, ныряем глубже.                  offset 70, limit 100
# ---------------------------------------------------------------------------
set -u
export HOME="/c/Users/Михаил Соколенко"
export PYTHONIOENCODING=utf-8 PYTHONUTF8=1
cd "$HOME/Desktop/RedTeam" || { echo "нет рабочей директории"; exit 1; }

# трек: csv|label|offset|limit
TRACK_CFG="\
c3|candidates-c3-scored.csv|c3fresh|0|70
b3|candidates-b3-scored.csv|b3fresh|0|70
b8|candidates-b8-scored.csv|b8deep|70|100
weak|candidates-weak-scored.csv|weakdeep|70|100
d5|candidates-d5-scored.csv|d5deep|70|100"

TRACKS="c3 b3 b8 weak d5"
WORKERS=3
VERDICTS="TARGET,MARGINAL,WEAK"
LOG="data/scraped/selfheal.log"
DONE_MARK="data/scraped/.SELFHEAL_DONE"
mkdir -p data/scraped

log(){ echo "[$(date -u +%H:%M:%S)Z] $*" | tee -a "$LOG"; }
cfg_field(){ echo "$TRACK_CFG" | awk -F'|' -v t="$1" -v n="$2" '$1==t{print $n}'; }
csv_for(){    echo "data/candidates/$(cfg_field "$1" 2)"; }
label_for(){  cfg_field "$1" 3; }
offset_for(){ cfg_field "$1" 4; }
limit_for(){  cfg_field "$1" 5; }
shard_for(){  echo "data/scraped/files-$(label_for "$1").jsonl"; }

log "=== СТАРТ самолечащегося скрапа: треки [$TRACKS], воркеров $WORKERS ==="

# ---- ФАЗА 1: СОРСИНГ (серийно, resume по наличию CSV) --------------------
for t in $TRACKS; do
  csv="$(csv_for "$t")"
  if [ -s "$csv" ]; then
    log "сорсинг $t: CSV есть ($(wc -l <"$csv") строк) — пропуск (resume)"
    continue
  fi
  log "сорсинг $t → $csv (gh-search, серийно)"
  py tools/sourcing/source_candidates.py --track "$t" >>"$LOG" 2>&1 \
    && log "сорсинг $t готов" \
    || log "!! сорсинг $t rc=$? (продолжаю, скрап переберёт что есть)"
done

# ---- ФАЗА 2: СКРАП (параллельно WORKERS батчами; resume по шардам) --------
scrape_one(){
  local t="$1" csv shard label off lim
  csv="$(csv_for "$t")"; shard="$(shard_for "$t")"
  label="$(label_for "$t")"; off="$(offset_for "$t")"; lim="$(limit_for "$t")"
  if [ -s "$shard" ]; then log "скрап $t: шард $label готов — пропуск (resume)"; return 0; fi
  if [ ! -s "$csv" ]; then log "!! скрап $t: нет CSV ($csv) — пропуск"; return 0; fi
  log "скрап $t старт (label $label, offset $off, limit $lim)"
  py tools/scraping/scrape_repos.py --candidates "$csv" --label "$label" \
     --offset "$off" --limit "$lim" --verdicts "$VERDICTS" >>"$LOG" 2>&1 \
    && log "скрап $t готов → $shard" \
    || log "!! скрап $t rc=$? (шард не записан → переберётся в след. раунде)"
}

ATTEMPT=0
while :; do
  ATTEMPT=$((ATTEMPT+1))
  pending=""
  for t in $TRACKS; do [ -s "$(shard_for "$t")" ] || pending="$pending $t"; done
  if [ -z "$pending" ]; then log "ВСЕ шарды готовы — скрап завершён"; break; fi
  if [ "$ATTEMPT" -gt 8 ]; then log "!! лимит 8 попыток исчерпан, остались:$pending"; break; fi
  log "раунд $ATTEMPT — осталось:$pending (параллель $WORKERS)"
  batch=()
  for t in $pending; do
    scrape_one "$t" &
    batch+=($!)
    if [ "${#batch[@]}" -ge "$WORKERS" ]; then wait "${batch[@]}"; batch=(); fi
  done
  [ "${#batch[@]}" -gt 0 ] && wait "${batch[@]}"
  still=""
  for t in $TRACKS; do [ -s "$(shard_for "$t")" ] || still="$still $t"; done
  if [ -n "$still" ]; then log "после раунда $ATTEMPT осталось:$still — пауза 30с"; sleep 30; fi
done

log "=== ИТОГ. Свежие шарды этого прогона: ==="
for t in $TRACKS; do
  s="$(shard_for "$t")"; [ -s "$s" ] && log "  $t: $(wc -l <"$s") строк → $s"
done
date -u +%Y-%m-%dT%H:%M:%SZ > "$DONE_MARK"
log "=== ГОТОВО (маркер $DONE_MARK). Далее: rebuild корпуса → v3.1.1 → бенч ==="
