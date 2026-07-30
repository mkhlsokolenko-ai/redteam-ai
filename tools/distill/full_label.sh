#!/bin/bash
# Red Team AI — КРУПНАЯ deepseek-разметка recall-gap пула (скрап УБРАН как избыточный:
# пул candidate-насыщен, все hungry-классы упирались в кап 900). Высокие капы => вскрываем
# истинный объём supply и метим по-крупному. Учитель = deepseek-chat (декорреляция от Стратега).
# Resumable по sha: дописывает в тот же candidates_labeled_ds.jsonl (1743 уже размечено — не тронем).
set -uo pipefail
export HOME="/c/Users/Михаил Соколенко"
export PYTHONIOENCODING=utf-8 PYTHONUTF8=1
cd "$HOME/Desktop/RedTeam" || exit 1

if [ -z "${ROUTERAI_API_KEY:-}" ]; then
  ROUTERAI_API_KEY=$(gh api repos/mkhlsokolenko-ai/pmhucks/contents/.env --jq '.content' 2>/dev/null \
      | base64 -d 2>/dev/null | grep '^VITE_ROUTER_AI_KEY=' | cut -d= -f2- | tr -d '\r')
  export ROUTERAI_API_KEY
fi
[ -z "${ROUTERAI_API_KEY:-}" ] && { echo "!! нет VITE_ROUTER_AI_KEY"; exit 1; }
echo "[full] ключ ок (len=${#ROUTERAI_API_KEY})"

echo "########## ОТБОР (высокий кап — вскрываем истинный supply) $(date +%H:%M:%S) ##########"
py tools/distill/select_candidates.py \
   --cap-hungry 4000 --cap-mid 3000 --cap-lo 2500 || { echo "!! select rc=$?"; exit 1; }
echo "ИТОГО кандидатов:"; wc -l data/distill/candidates_distill.jsonl

echo "########## РАЗМЕТКА deepseek (resume, воркеров 8) $(date +%H:%M:%S) ##########"
py tools/distill/deepseek_label.py \
   --candidates data/distill/candidates_distill.jsonl \
   --out data/distill/candidates_labeled_ds.jsonl \
   --workers 8 || { echo "!! label rc=$?"; exit 1; }

echo "########## ГОТОВО $(date +%H:%M:%S) ##########"
py - <<'PY'
import json,collections
c=collections.Counter(); p=collections.Counter()
for l in open("data/distill/candidates_labeled_ds.jsonl",encoding="utf-8"):
    r=json.loads(l); c[r["weak_class"]]+=1; p[r["weak_class"]]+=int(r["vuln"])
for cls in sorted(c,key=lambda k:-c[k]):
    print(f"  {cls:26s} размечено {c[cls]:5d}  vuln+={p[cls]:4d}  ({100*p[cls]/max(c[cls],1):.1f}%)")
print(f"  ИТОГО {sum(c.values())}  vuln+={sum(p.values())}")
PY
