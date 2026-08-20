#!/usr/bin/env bash
# 👁 Маховик-харвест: клонирует публичные репо-кандидаты (candidates-scored.csv, verdict=TARGET/MARGINAL)
# батчами → argus_harvest (Semgrep Layer-0 → Экзекьютер verify) → confirmed_seeds + durable-сток app-tier.
# Копит до TARGET меток или пока кандидаты не кончатся. Идемпотентен (дедуп в argus_harvest + в стоке).
#
#   TARGET=100 WORKERS=2 setsid nohup bash tools/argus/harvest_loop.sh >logs/harvest.log 2>&1 &
set -u
ROOT=/root/RedTeam
cd "$ROOT"
[ -f "$ROOT/.easm_secret" ] && . "$ROOT/.easm_secret"    # HARVEST_SINK_URL/SECRET + SERPER
export SEMGREP_BIN="$ROOT/.venv/bin/semgrep"             # semgrep в venv, не в PATH (иначе FileNotFoundError)
export PATH="/usr/local/bin:/root/.local/bin:$PATH"
TARGET="${TARGET:-100}"
WORKERS="${WORKERS:-2}"
BATCH="${BATCH:-15}"
CAP="${CAP:-20}"          # макс. сидов на класс — против перекоса (d3 не зальёт остальные)
WINDOW_SEC="${WINDOW_SEC:-0}"   # тайм-бокс в секундах (0=без лимита); для ночного окна 02-06 = 14400
_END=$(( $(date +%s) + WINDOW_SEC ))
past_deadline(){ [ "$WINDOW_SEC" -gt 0 ] && [ "$(date +%s)" -ge "$_END" ]; }
CSV="$ROOT/data/candidates/candidates-scored.csv"
CLONES="$ROOT/data/harvest_clones"
OUT="$ROOT/data/argus/confirmed_seeds.jsonl"
SEEN="$ROOT/data/argus/seen_repos.txt"     # уже просканенные репо — не берём повторно (экономим GPU)
VENV="$ROOT/.venv/bin/python"
mkdir -p "$CLONES" "$(dirname "$OUT")"; touch "$SEEN"

# СБАЛАНСИРОВАННЫЙ счёт: сумма min(кол-во класса, CAP) — избыток d3 сверх CAP не засчитывается,
# поэтому loop продолжает добирать редкие классы, а не стопится на перекосе.
count(){ "$VENV" - "$OUT" "$CAP" <<'PY'
import json,sys,collections,os
p,cap=sys.argv[1],int(sys.argv[2]); c=collections.Counter()
if os.path.exists(p):
    for l in open(p,encoding="utf-8"):
        try:c[json.loads(l)["cls"]]+=1
        except:pass
print(sum(min(v,cap) for v in c.values()))
PY
}
# URL-кандидаты (col2=html_url) где verdict(col13) ∈ VERDICTS; $2 до кавычек-полей → безопасно.
# VERDICTS env: для ДЕФИЦИТА добавляем WEAK (дефицитные moat-классы насорсены как WEAK, иначе скип).
VERDICT_RE="${VERDICT_RE:-^(TARGET|MARGINAL)$}"
mapfile -t URLS < <(awk -F, -v re="$VERDICT_RE" 'NR>1 && $13 ~ re {print $2}' "$CSV")
echo ">>> харвест старт: цель $TARGET, воркеров $WORKERS, кандидатов ${#URLS[@]}, уже собрано $(count)"

i=0
while :; do
  past_deadline && { echo ">>> тайм-бокс истёк на $(count) метках (докопим в след. окно — seen-репо не пере-сканим)"; break; }
  c=$(count); [ "$c" -ge "$TARGET" ] && { echo ">>> ЦЕЛЬ ДОСТИГНУТА: $c меток"; break; }
  [ "$i" -ge "${#URLS[@]}" ] && { echo ">>> кандидаты исчерпаны на $c метках"; break; }
  # склонировать батч
  b=0; rm -rf "$CLONES"/* 2>/dev/null
  while [ "$b" -lt "$BATCH" ] && [ "$i" -lt "${#URLS[@]}" ]; do
    url="${URLS[$i]}"; i=$((i+1))
    name=$(echo "$url" | sed 's#https\?://github.com/##;s#/#__#g;s#\.git$##')
    grep -qxF "$name" "$SEEN" && continue      # уже сканили этот репо — пропускаем (не пере-клонируем)
    echo "$name" >> "$SEEN"                     # помечаем ДО скана (репо-факт, не результат)
    timeout -k 30 120 git clone --depth 1 --single-branch --no-tags -q "$url" "$CLONES/$name" 2>/dev/null && b=$((b+1))
  done
  echo ">>> [$(date +%H:%M:%S)] склонировано $b (позиция $i/${#URLS[@]}), меток $(count) → harvest…"
  "$VENV" tools/argus/argus_harvest.py --scan "$CLONES" --workers "$WORKERS" \
      --cap-per-class "$CAP" --executor-url http://127.0.0.1:8904 --out "$OUT" 2>&1 | tail -20
done
rm -rf "$CLONES"/* 2>/dev/null
echo ">>> харвест завершён: итого $(count) меток"
