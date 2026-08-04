#!/usr/bin/env python3
"""
Red Team AI — #4 SOFT co-гейт + #5 ABSTENTION (precision-раунд).

На выжившие Экзекьютера натравливаем декоррелир. Qwen-8B-Верификатор (на ai-native НЕ слеп).
Три корзины по вердикту Qwen:
  CONFIRMED → high-confidence (оба судьи «да»)              → в отчёт
  UNCERTAIN → #5 ABSTENTION (Экзекьютер да, Qwen не уверен) → human-review (не FP, не потеря)
  REFUTED   → #4 drop (Qwen активно опроверг)               → отсекаем шум

#4 SOFT-гейт (в отличие от жёсткого ∩, что срезал 2 TP): keep = CONFIRMED ∪ UNCERTAIN
(дропаем ТОЛЬКО REFUTED). #5 abstention: high-precision = CONFIRMED; спорное → человеку.

Вход:  --surv data/argus/prodrepo_reasoning.jsonl  (survivors Экзекьютера, с кодом)
       --verifier-url http://127.0.0.1:8900
Выход: три .jsonl (confirmed/abstain/dropped) + счётчики.
"""
from __future__ import annotations
import argparse, json, os, sys, urllib.request, collections
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

ROOT = Path(__file__).resolve().parents[2]


def verify(url, cls, code, timeout=120):
    body = json.dumps({"class": cls, "bundle": code[:12000]}).encode()
    req = urllib.request.Request(url.rstrip("/") + "/verify", data=body,
                                 headers={"Content-Type": "application/json"})
    for _ in range(2):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read()).get("verdict", "UNCERTAIN")
        except Exception:
            pass
    return "ERR"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--surv", default="data/argus/prodrepo_reasoning.jsonl")
    ap.add_argument("--verifier-url", default="http://127.0.0.1:8900")
    ap.add_argument("--out-prefix", default="data/argus/cogate")
    ap.add_argument("--workers", type=int, default=6)
    a = ap.parse_args()
    rows = [json.loads(l) for l in open(a.surv, encoding="utf-8") if l.strip()]
    print(f"[cogate] survivors Экзекьютера={len(rows)}", file=sys.stderr)

    def work(r):
        return r, verify(a.verifier_url, r["cls"], r.get("code", ""))

    buckets = {"CONFIRMED": [], "UNCERTAIN": [], "REFUTED": [], "ERR": []}
    with ThreadPoolExecutor(max_workers=a.workers) as ex:
        for fut in as_completed([ex.submit(work, r) for r in rows]):
            r, v = fut.result()
            buckets.get(v, buckets["ERR"]).append(r)
    for name in ("confirmed", "abstain", "dropped"):
        key = {"confirmed": "CONFIRMED", "abstain": "UNCERTAIN", "dropped": "REFUTED"}[name]
        with open(f"{a.out_prefix}_{name}.jsonl", "w", encoding="utf-8") as f:
            for r in buckets[key]:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")

    c, u, rf = len(buckets["CONFIRMED"]), len(buckets["UNCERTAIN"]), len(buckets["REFUTED"])
    print(f"\n[cogate] CONFIRMED(high)={c}  UNCERTAIN(abstain→human)={u}  REFUTED(drop)={rf}  ERR={len(buckets['ERR'])}")
    print(f"  #4 SOFT-гейт (keep=CONFIRMED∪UNCERTAIN, дроп только REFUTED): {c+u}/{len(rows)} выжило, {rf} отсеяно")
    print(f"  #5 ABSTENTION: high-precision surface={c} (оба судьи), на человека={u}")
    per = collections.Counter(r["cls"] for r in buckets["CONFIRMED"])
    print(f"  CONFIRMED по классам: {dict(per)}")


if __name__ == "__main__":
    main()
