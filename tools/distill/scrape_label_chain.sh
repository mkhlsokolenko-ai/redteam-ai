#!/bin/bash
# Red Team AI — цепочка РАЗМЕТКИ recall-gap кандидатов ДИПСИКОМ (декорреляция от Стратега).
# Джоб 2 (параллельно скрапу и тренировке на боксе). НЕ трогает GPU: select=CPU, label=HTTP.
#   1) select_candidates.py  — recall-gap из пула data/scraped/files*.jsonl (вкл. свежие fresh-шарды)
#   2) deepseek_label.py      — учитель = deepseek-chat (routerai), verdict-only, resumable по sha
# Учитель НЕ Стратег-32B (§0.5 декорреляция) и НЕ на GPU. Ключ = VITE_ROUTER_AI_KEY из pmhucks/.env.
# Resume: обе стадии дедуп/докат — можно перезапускать после того как скрап дольёт пул.
set -uo pipefail
export HOME="/c/Users/Михаил Соколенко"
export PYTHONIOENCODING=utf-8 PYTHONUTF8=1
cd "$HOME/Desktop/RedTeam" || exit 1

# --- ключ RouterAI (тот же паттерн, что farm_deepseek.sh / farm_verifier_gaps.sh) ---
if [ -z "${ROUTERAI_API_KEY:-}" ]; then
  ROUTERAI_API_KEY=$(gh api repos/mkhlsokolenko-ai/pmhucks/contents/.env --jq '.content' 2>/dev/null \
      | base64 -d 2>/dev/null | grep '^VITE_ROUTER_AI_KEY=' | cut -d= -f2- | tr -d '\r')
  export ROUTERAI_API_KEY
fi
if [ -z "${ROUTERAI_API_KEY:-}" ]; then
  echo "!! НЕ достал VITE_ROUTER_AI_KEY (нужен gh auth + сеть) — разметку не запускаю."
  exit 1
fi
echo "[chain] ключ RouterAI получен (len=${#ROUTERAI_API_KEY})"

echo "########## СТАДИЯ 1: ОТБОР recall-gap кандидатов $(date +%H:%M:%S) ##########"
py tools/distill/select_candidates.py \
   --cap-hungry 900 --cap-mid 600 --cap-lo 400 || { echo "!! select rc=$?"; exit 1; }
echo "отобрано:"; wc -l data/distill/candidates_distill.jsonl 2>/dev/null

echo "########## СТАДИЯ 2: РАЗМЕТКА deepseek (декорреляция) $(date +%H:%M:%S) ##########"
py tools/distill/deepseek_label.py \
   --candidates data/distill/candidates_distill.jsonl \
   --out data/distill/candidates_labeled_ds.jsonl \
   --workers 6 || { echo "!! label rc=$?"; exit 1; }

echo "########## ГОТОВО $(date +%H:%M:%S) ##########"
echo "размечено (vuln-распределение):"
py - <<'PY'
import json,collections
c=collections.Counter(); v=collections.Counter()
for l in open("data/distill/candidates_labeled_ds.jsonl",encoding="utf-8"):
    r=json.loads(l); c[r["weak_class"]]+=1; v[(r["weak_class"],r["vuln"])]+=1
for cls in sorted(c):
    pos=v[(cls,True)]; print(f"  {cls:28s} всего {c[cls]:5d}  vuln+={pos:4d}  neg={c[cls]-pos}")
PY
