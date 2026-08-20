#!/usr/bin/env python3
"""Дефицит-репорт: покрытие СЛАБЫХ (supply-лимит/низкий recall) классов vs цель — что добивать
до курированного ретрейна. Источник: durable-сток app-tier (/count) ИЛИ локальные сид-файлы (--local).

  python tools/argus/deficit_report.py                     # из durable-стока (нужен HARVEST_SINK_SECRET)
  python tools/argus/deficit_report.py --local data/argus/confirmed_seeds.jsonl data/mutant/mutant_gold.jsonl
Выход: таблица класс→есть/нужно + JSON {deficit:{cls:N}} (машиночитаемо для оркестратора).
"""
import argparse
import json
import os
import sys
import urllib.request
from collections import Counter

# Слабые/целевые классы (низкий recall по held-out + supply-лимит). d3/c2 исключены — насыщены и доминируют.
WEAK_TARGET = ["a3_sqli", "a5_cmdi", "b1_missing_rls", "b2_idor", "b2c_route_no_auth", "b3_service_role_client",
               "b5_prompt_injection", "b5b_cot_forgery", "b7_agent_tools", "b8_sandbox_escape", "c1_embed_egress",
               "c3_cloud_misconfig", "c5_public_share", "d2_ssrf", "d4_insecure_output", "d5_sysprompt_leak",
               "openai-missing-moderation"]


def from_sink() -> dict:
    url = os.environ.get("HARVEST_SINK_URL", "https://red-team.tech/internal/harvest-seed")
    sec = os.environ.get("HARVEST_SINK_SECRET", "")
    req = urllib.request.Request(url + "/count", headers={"X-Sink-Secret": sec})
    return json.load(urllib.request.urlopen(req, timeout=20)).get("by_class", {})


def from_local(paths) -> dict:
    c = Counter()
    for p in paths:
        try:
            for line in open(p, encoding="utf-8"):
                if not line.strip():
                    continue
                r = json.loads(line)
                cls = r.get("cls") or (r.get("classes") or [None])[0] or r.get("weak_class")
                if cls:
                    c[cls] += 1
        except FileNotFoundError:
            pass
    return dict(c)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--local", nargs="*", help="считать из локальных сид-файлов вместо стока")
    ap.add_argument("--target", type=int, default=40, help="цель на слабый класс")
    ap.add_argument("--json", action="store_true", help="только JSON-дефицит (для оркестратора)")
    a = ap.parse_args()

    by_class = from_local(a.local) if a.local else from_sink()
    deficit = {c: max(0, a.target - by_class.get(c, 0)) for c in WEAK_TARGET}
    total_have = sum(by_class.get(c, 0) for c in WEAK_TARGET)
    total_need = sum(deficit.values())

    if a.json:
        print(json.dumps({"deficit": deficit, "have": total_have, "need": total_need}, ensure_ascii=False))
        return
    print(f"=== ДЕФИЦИТ СЛАБЫХ КЛАССОВ (цель {a.target}/класс) — источник: {'локаль' if a.local else 'durable-сток'} ===")
    for c in sorted(WEAK_TARGET, key=lambda x: -deficit[x]):
        have = by_class.get(c, 0)
        bar = "█" * min(have, a.target) + "·" * deficit[c]
        print(f"  {c:22} {have:3}/{a.target}  {'OK ' if deficit[c] == 0 else 'добить +' + str(deficit[c]):9} {bar}")
    print(f"  {'ИТОГО слабых':22} {total_have:3}      нужно ещё {total_need}")
    print(f"\nСледующее к добиванию: {[c for c in sorted(WEAK_TARGET, key=lambda x: -deficit[x]) if deficit[c]][:5]}", file=sys.stderr)


if __name__ == "__main__":
    main()
