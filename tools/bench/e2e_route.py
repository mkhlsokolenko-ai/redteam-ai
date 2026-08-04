#!/usr/bin/env python3
"""
Red Team AI — сборка E2E с PER-CLASS роутингом → pred-file для bench_models
(тот же скорер, что у фронтир-замера → прямое сравнение).

Роутинг:
  • НЕ-слепые классы  → предсказание ворот (Гончая-3B v312ds).
  • СЛЕПЫЕ (a3/a5/b2/d2) → ворота ИЛИ zero-shot специалисты (Mistral/Yi).
      - consensus: оба специалиста согласны (precision-favoring)
      - union:     хотя бы один (recall-favoring)
Пишет ДВА pred-file (consensus/union) для сравнения обеих политик.
"""
import argparse, json, hashlib


def sha(s: str) -> str:
    return hashlib.sha256((s or "").strip().encode("utf-8", "ignore")).hexdigest()


def load_scan(path):
    d = {}
    for l in open(path, encoding="utf-8"):
        if not l.strip():
            continue
        r = json.loads(l)
        d[(r["sha"], r["cls"])] = bool(r["vuln"])
    return d


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--heldout", required=True)
    ap.add_argument("--gate", required=True, help="pred-file ворот {key/sha, classes}")
    ap.add_argument("--mistral", required=True)
    ap.add_argument("--yi", required=True)
    ap.add_argument("--blind", default="a3_sqli,a5_cmdi,b2_idor,d2_ssrf")
    ap.add_argument("--out-consensus", required=True)
    ap.add_argument("--out-union", required=True)
    a = ap.parse_args()

    BLIND = set(a.blind.split(","))
    rows = [json.loads(l) for l in open(a.heldout, encoding="utf-8") if l.strip()]
    gate = {}
    for l in open(a.gate, encoding="utf-8"):
        if not l.strip():
            continue
        r = json.loads(l)
        gate[r.get("key") or r.get("sha")] = set(r.get("classes", []))
    mis = load_scan(a.mistral)
    yi = load_scan(a.yi)

    wc = open(a.out_consensus, "w", encoding="utf-8")
    wu = open(a.out_union, "w", encoding="utf-8")
    for r in rows:
        s = sha(r["code"])
        g = gate.get(s, set())
        base = {c for c in g if c not in BLIND}   # не-слепые от ворот
        cons = set(base); uni = set(base)
        for c in BLIND:
            gate_hit = c in g
            m = mis.get((s, c), False); y = yi.get((s, c), False)
            if gate_hit or (m and y):
                cons.add(c)
            if gate_hit or m or y:
                uni.add(c)
        wc.write(json.dumps({"key": s, "classes": sorted(cons)}, ensure_ascii=False) + "\n")
        wu.write(json.dumps({"key": s, "classes": sorted(uni)}, ensure_ascii=False) + "\n")
    wc.close(); wu.close()
    print(f"[e2e_route] {len(rows)} файлов → consensus={a.out_consensus} union={a.out_union}")


if __name__ == "__main__":
    main()
