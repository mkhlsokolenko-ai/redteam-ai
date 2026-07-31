#!/bin/bash
# Red Team AI — прогон 606-цели (disagree+ds_only_pos) через АРБИТРА Sonnet-4.6.
# Маршрут = RouterAI (routerai.ru), НЕ api.anthropic.com (там policy-отказ на red-team).
# Ключ = приватный .env через gh (тот же источник, что deepseek-разметка).
set -uo pipefail
export HOME="/c/Users/Михаил Соколенко"
export PYTHONIOENCODING=utf-8 PYTHONUTF8=1
cd "$HOME/Desktop/RedTeam" || exit 1

if [ -z "${ROUTERAI_API_KEY:-}" ]; then
  ROUTERAI_API_KEY=$(gh api repos/mkhlsokolenko-ai/pmhucks/contents/.env --jq '.content' 2>/dev/null \
      | base64 -d 2>/dev/null | grep '^VITE_ROUTER_AI_KEY=' | cut -d= -f2- | tr -d '\r')
  export ROUTERAI_API_KEY
fi
[ -z "${ROUTERAI_API_KEY:-}" ] && { echo "!! нет VITE_ROUTER_AI_KEY (gh auth + сеть)"; exit 1; }
echo "[sonnet] ключ ок (len=${#ROUTERAI_API_KEY})"

echo "########## ОТБОР 606-цели $(date +%H:%M:%S) ##########"
py tools/distill/select_sonnet_target.py \
   --out data/distill/sonnet_target.jsonl || { echo "!! select rc=$?"; exit 1; }

echo "########## РАЗМЕТКА Sonnet-4.6 (RouterAI, воркеров 4) $(date +%H:%M:%S) ##########"
py tools/distill/sonnet_label.py \
   --candidates data/distill/sonnet_target.jsonl \
   --out data/distill/verdicts_sonnet.jsonl \
   --workers 4 || { echo "!! label rc=$?"; exit 1; }

echo "########## ГОТОВО $(date +%H:%M:%S) ##########"
py - <<'PY'
import json,collections
c=collections.Counter(); p=collections.Counter()
for l in open("data/distill/verdicts_sonnet.jsonl",encoding="utf-8"):
    l=l.strip()
    if not l: continue
    r=json.loads(l); c[r["weak_class"]]+=1; p[r["weak_class"]]+=int(r["vuln"])
for cls in sorted(c,key=lambda k:-c[k]):
    print(f"  {cls:26s} размечено {c[cls]:4d}  vuln+={p[cls]:3d}  ({100*p[cls]/max(c[cls],1):.1f}%)")
print(f"  ИТОГО {sum(c.values())}  vuln+={sum(p.values())}")
PY
