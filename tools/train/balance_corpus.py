#!/usr/bin/env python3
"""Баланс трейн-корпуса: кап перепредставленных классик-классов (провенанс сотнями-тысячами),
чтобы не задавили moat-классы (~50). Strided-сэмпл для разнообразия (не первые N подряд).

Вход: data/train/train_positives.jsonl. Выход: data/train/train_balanced.jsonl.
Запуск: python tools/train/balance_corpus.py [CAP]
"""
import json, sys, collections

sys.stdout.reconfigure(encoding="utf-8") if hasattr(sys.stdout, "reconfigure") else None
CAP = int(sys.argv[1]) if len(sys.argv) > 1 else 150
SRC = "data/train/train_positives.jsonl"
OUT = "data/train/train_balanced.jsonl"

byc = collections.defaultdict(list)
for l in open(SRC, encoding="utf-8"):
    d = json.loads(l)
    byc[d["cls"]].append(d)

out = open(OUT, "w", encoding="utf-8")
print(f"CAP={CAP}")
print(f"{'класс':24s} {'было':>6s} {'взято':>6s}")
kept_total = 0
for cls, rows in sorted(byc.items(), key=lambda x: -len(x[1])):
    n = len(rows)
    if n > CAP:
        step = n / CAP
        keep = [rows[int(i * step)] for i in range(CAP)]   # strided — разнообразие по файлу
    else:
        keep = rows
    for r in keep:
        out.write(json.dumps(r, ensure_ascii=False) + "\n")
    kept_total += len(keep)
    print(f"{cls:24s} {n:6d} {len(keep):6d}{'  (капнут)' if n > CAP else ''}")
print(f"{'ИТОГО':24s} {sum(len(v) for v in byc.values()):6d} {kept_total:6d}")
