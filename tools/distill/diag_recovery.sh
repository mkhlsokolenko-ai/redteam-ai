#!/usr/bin/env bash
# Red Team AI — СТРАТИФ-ДИАГНОСТИКА слепоты DeepSeek по классам (идея юзера 2026-08-02).
# НЕ жечь бюджет полным пересудом: сэмпл 250/класс РАВНОМЕРНО по пулу → 2-судейный консенсус
# → gate: recovery >=3% = DeepSeek слеп (полный пересуд окупается) / <3% = отработал чётко (скип).
# Стратификация (не первые N) — пул упорядочен по репо/скрапу, первые N смещены.
set -u
cd "$(dirname "$0")/../.." || exit 1
ENVFILE="/c/Users/Михаил Соколенко/Desktop/pmhucks/.env"
export ROUTERAI_API_KEY="$(grep -iE 'VITE_ROUTER_AI_KEY' "$ENVFILE" | head -1 | cut -d= -f2- | tr -d '"'"'"'\r')"
export PYTHONIOENCODING=utf-8
[ -n "$ROUTERAI_API_KEY" ] || { echo "НЕТ ключа"; exit 1; }
PY=python
V=data/distill/verdicts_deepseek.jsonl
DIAG=data/distill/_diag_recovery.jsonl
: > "$DIAG"   # чистим прошлый diag-прогон

echo "=== СТРАТИФ-ДИАГНОСТИКА старт (250/класс, gate 3%) ==="

# ГРУППА A: ROUTE-wide НЕ deepseek → родные спец-судьи (честно, правильный специалист на класс)
$PY tools/distill/rejoin_negatives.py --verdicts "$V" \
  --classes a3_sqli a5_cmdi b2_idor d4_insecure_output b3_service_role_client c3_cloud_misconfig \
  --sample 250 --out data/distill/_diag_natural.jsonl
$PY tools/distill/consensus_route.py --candidates data/distill/_diag_natural.jsonl \
  --tag diag_nat --bank "$DIAG"

# ГРУППА B: ROUTE-wide=deepseek (b5/b8/d2/d5) → форс НЕ-DS пара GLM×GPT (иначе слепой судит слепого)
$PY tools/distill/rejoin_negatives.py --verdicts "$V" \
  --classes b5_prompt_injection b8_sandbox_escape d2_ssrf d5_sysprompt_leak \
  --sample 250 --out data/distill/_diag_override.jsonl
$PY tools/distill/consensus_route.py --candidates data/distill/_diag_override.jsonl \
  --tag diag_ovr --wide z-ai/glm-5 --confirm openai/gpt-5.2-chat --bank "$DIAG"

echo "=== DIAG ГОТОВ -> $DIAG ==="
$PY - <<'PYEOF'
import json, collections
c = collections.Counter()
for l in open("data/distill/_diag_recovery.jsonl", encoding="utf-8"):
    l = l.strip()
    if l:
        c[json.loads(l)["weak_class"]] += 1
print("recovery/250 по классам (gate 3% = 7-8 из 250):")
for cls, n in c.most_common():
    pct = 100.0 * n / 250
    gate = "СЛЕП>=3%" if pct >= 3 else "чист<3%"
    print(f"    {cls:26s} {n:3d}/250  {pct:4.1f}%  {gate}")
print("итого консенсус-позитивов:", sum(c.values()))
PYEOF