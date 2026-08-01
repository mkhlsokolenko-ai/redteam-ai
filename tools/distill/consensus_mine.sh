#!/bin/bash
# Red Team AI — ПОВТОРЯЕМЫЙ КОНСЕНСУС-МАЙНИНГ (2-судейный, дёшево→дорого).
#
# Урок r2 (2026-08): single-judge позитивы = шум = регресс. Консенсус (оба судьи POS)
# = чистое топливо. Пайплайн: DeepSeek-невод (дёшево по ВСЕМ) → GPT подтверждает только
# DeepSeek-POS (дорого, но мало) → пересечение = чистые позитивы → в consensus_bank.
#
# Один раунд = одна команда. Копит в data/distill/consensus_bank.jsonl (union-дедуп по sha).
# Resume по sha в обоих судьях — прерывания безопасны.
#
# Запуск:
#   bash tools/distill/consensus_mine.sh <candidates.jsonl> <tag>
#   пример: bash tools/distill/consensus_mine.sh data/distill/anchor_ds_target.jsonl anchor2
set -uo pipefail
export HOME="/c/Users/Михаил Соколенко"
export PYTHONIOENCODING=utf-8 PYTHONUTF8=1
cd "$HOME/Desktop/RedTeam" || exit 1

CAND="${1:?нужен candidates.jsonl}"
TAG="${2:?нужен tag}"
DS_MODEL="${DS_MODEL:-deepseek/deepseek-chat}"
GPT_MODEL="${GPT_MODEL:-openai/gpt-5.2-chat}"
DSV="data/distill/cm_${TAG}_ds.jsonl"      # DeepSeek вердикты
POS="data/distill/cm_${TAG}_dspos.jsonl"   # DeepSeek-POS (с кодом) → в GPT
GPTV="data/distill/cm_${TAG}_gpt.jsonl"     # GPT-подтверждение
BANK="data/distill/consensus_bank.jsonl"

if [ -z "${ROUTERAI_API_KEY:-}" ]; then
  ROUTERAI_API_KEY=$(gh api repos/mkhlsokolenko-ai/pmhucks/contents/.env --jq '.content' 2>/dev/null \
      | base64 -d 2>/dev/null | grep '^VITE_ROUTER_AI_KEY=' | cut -d= -f2- | tr -d '\r')
  export ROUTERAI_API_KEY
fi
[ -z "${ROUTERAI_API_KEY:-}" ] && { echo "!! нет ROUTERAI_API_KEY"; exit 1; }
echo "[cm:$TAG] ключ ок (len=${#ROUTERAI_API_KEY}); кандидатов: $(wc -l < "$CAND")"

echo "########## СТАДИЯ 1 — DeepSeek невод ($DS_MODEL) $(date +%H:%M:%S) ##########"
ROUTERAI_MODEL="$DS_MODEL" py tools/distill/sonnet_label.py \
   --candidates "$CAND" --out "$DSV" --workers 8 || { echo "!! ds rc=$?"; exit 1; }

echo "########## Извлекаю DeepSeek-POS (с кодом) ##########"
py -c "
import json
n=0
with open('$POS','w',encoding='utf-8') as w:
    for l in open('$DSV',encoding='utf-8'):
        l=l.strip()
        if not l: continue
        r=json.loads(l)
        if r.get('vuln') and r.get('code'): w.write(json.dumps(r,ensure_ascii=False)+'\n'); n+=1
print('DeepSeek-POS к подтверждению:',n)
"

echo "########## СТАДИЯ 2 — GPT подтверждает POS ($GPT_MODEL) $(date +%H:%M:%S) ##########"
ROUTERAI_MODEL="$GPT_MODEL" py tools/distill/sonnet_label.py \
   --candidates "$POS" --out "$GPTV" --workers 4 || { echo "!! gpt rc=$?"; exit 1; }

echo "########## ПЕРЕСЕЧЕНИЕ → consensus_bank $(date +%H:%M:%S) ##########"
py -c "
import json
def load(f):
    d={}
    try:
        for l in open(f,encoding='utf-8'):
            l=l.strip()
            if l: r=json.loads(l); d[r['sha']]=r
    except FileNotFoundError: pass
    return d
ds=load('$DSV'); gpt=load('$GPTV')
# консенсус: оба судьи vuln=true
cons=[]
for sha,g in gpt.items():
    if g.get('vuln') and sha in ds and ds[sha].get('vuln'):
        cons.append({**g, 'judges':['deepseek','gpt'], 'source_tag':'$TAG'})
# банк: union-дедуп по sha
seen=set()
try:
    for l in open('$BANK',encoding='utf-8'):
        l=l.strip()
        if l: seen.add(json.loads(l)['sha'])
except FileNotFoundError: pass
new=[c for c in cons if c['sha'] not in seen]
with open('$BANK','a',encoding='utf-8') as w:
    for c in new: w.write(json.dumps(c,ensure_ascii=False)+'\n')
import collections
by=collections.Counter(c['weak_class'] for c in new)
print(f'[cm:$TAG] кандидатов судимо: {len(ds)}  DeepSeek-POS: {sum(1 for v in ds.values() if v.get(\"vuln\"))}')
print(f'[cm:$TAG] КОНСЕНСУС (оба POS): {len(cons)}  НОВЫХ в банк: {len(new)}  по классам: {dict(by)}')
print(f'[cm:$TAG] БАНК ВСЕГО: {len(seen)+len(new)}')
"
echo "########## ГОТОВО $(date +%H:%M:%S) ##########"
