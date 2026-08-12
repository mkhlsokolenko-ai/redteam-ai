#!/usr/bin/env python3
"""Классик-детекция A/B: гоняет /classic_batch на порту через held-out (классик-позитивы + негативы).
Сравнить Gemma-12B vs Qwen-Coder и т.п. Запуск: python3 bench_classic.py <port>"""
import json, sys, time, urllib.request

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8903
CLASSIC = {"a3_sqli", "a3_secret_leak", "a5_cmdi", "a5_ssrf", "b2_idor", "b2_broken_authz",
           "c1_missing_authz", "c5_path_traversal", "c3_cloud_misconfig", "c5_public_share"}
rows = [json.loads(l) for l in open("/root/RedTeam/data/bench/heldout_ALL.bench.jsonl", encoding="utf-8") if l.strip()]
pos, neg = [], []
for r in rows:
    tc = set(r.get("classes") or [])
    cc = tc & CLASSIC
    if cc:
        pos.append((r["code"][:4000], cc))
    elif not tc:
        neg.append((r["code"][:4000], set()))
CAP = int(sys.argv[2]) if len(sys.argv) > 2 else 25
pos = pos[:CAP]
neg = neg[:len(pos)]
sub = [(c, t, True) for c, t in pos] + [(c, t, False) for c, t in neg]


def post(items):
    r = urllib.request.Request(f"http://127.0.0.1:{PORT}/classic_batch", data=json.dumps({"items": items}).encode(),
                               headers={"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(r, timeout=1800))["results"]


t0 = time.time()
res = post([{"code": s[0]} for s in sub])
dt = time.time() - t0
TP = FP = FN = TN = 0
for (code, tc, ispos), rr in zip(sub, res):
    pred = set(rr.get("classes", []))
    if ispos:
        TP += 1 if (tc & pred) else 0
        FN += 0 if (tc & pred) else 1
    else:
        FP += 1 if pred else 0
        TN += 1 if not pred else 0
P = TP / (TP + FP) if TP + FP else 0.0
R = TP / (TP + FN) if TP + FN else 0.0
F1 = 2 * P * R / (P + R) if P + R else 0.0
print(f"port {PORT}: {len(sub)} примеров ({len(pos)} классик-поз / {len(neg)} нег) за {dt:.0f}с")
print(f"  classic P={P:.2f} R={R:.2f} F1={F1:.2f} | TP{TP} FP{FP} FN{FN} TN{TN} | {dt/max(1,len(sub)):.2f}с/шт")
