#!/usr/bin/env python3
"""
Плечо C — свод: Гончая v3 (surface-гейт) × Стратег (кэш из run_ab).

Плечо C pred = Гончая предсказала НЕпустой набор классов  AND  Стратег=vuln.
Сравниваем с A (регекс-гейт) и B (всё→Стратег). Главный вопрос: закрывает ли обученный
3B зазор B−A на EVASIVE (где регекс промахнулся) — или просто повторяет регекс.

Вход:  data/ab_test/ab_results.json (rows: label/regex_expected/regex_hit/strateg_vuln/chain)
        data/ab_test/ab_hound_preds.json ({id: [classes]}) — с сервера
Запуск: py tools/ab/compute_arm_c.py
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
res = json.load(open(ROOT / "data" / "ab_test" / "ab_results.json", encoding="utf-8"))
preds = json.load(open(ROOT / "data" / "ab_test" / "ab_hound_preds.json", encoding="utf-8"))
rows = res["rows"]


def pred(r, arm):
    if arm == "A":
        return r["regex_hit"] and r["strateg_vuln"]
    if arm == "B":
        return r["strateg_vuln"]
    # C: Гончая-гейт (непустой surface) AND Стратег
    hound_fire = len(preds.get(r["id"], [])) > 0
    return hound_fire and r["strateg_vuln"]


def metrics(arm, subset=None):
    rs = [r for r in rows if subset is None or subset(r)]
    vuln = [r for r in rs if r["label"] == "vuln"]
    ben = [r for r in rs if r["label"] == "benign"]
    tp = sum(1 for r in vuln if pred(r, arm))
    fp = sum(1 for r in ben if pred(r, arm))
    rec = tp / len(vuln) if vuln else None
    prec = tp / (tp + fp) if (tp + fp) else None
    return tp, len(vuln), fp, len(ben), rec, prec


def fmt(m):
    tp, vn, fp, bn, rec, prec = m
    r = "-" if rec is None else f"{rec:.2f}"
    p = "-" if prec is None else f"{prec:.2f}"
    return f"recall {r} ({tp}/{vn})  precision {p} (FP {fp}/{bn})"


subsets = {
    "всё": None,
    "canonical": lambda r: r["regex_expected"] == "hit" and r["label"] == "vuln",
    "EVASIVE": lambda r: r["regex_expected"] == "miss" and r["label"] == "vuln",
    "chain": lambda r: r["chain"],
}
print("id                            label   regex  hound-preds")
for r in rows:
    print(f"{r['id']:28} {r['label']:7} {'HIT' if r['regex_hit'] else 'miss':4}  {preds.get(r['id'], [])}")
print()
for arm, name in [("A", "A регекс->Стратег"), ("B", "B всё->Стратег"), ("C", "C Гончая->Стратег")]:
    print(f"{name}")
    for sn, sf in subsets.items():
        print(f"   {sn:10}: {fmt(metrics(arm, sf))}")
ra = metrics("A", subsets["EVASIVE"])[4] or 0
rb = metrics("B", subsets["EVASIVE"])[4] or 0
rc = metrics("C", subsets["EVASIVE"])[4] or 0
print(f"\nEVASIVE recall: A={ra:.2f}  B(потолок)={rb:.2f}  C(Гончая v3)={rc:.2f}")
print(f"Гончая закрыла зазора: {(rc-ra):.2f} из {(rb-ra):.2f} возможного",
      f"= {(rc-ra)/(rb-ra)*100:.0f}%" if rb > ra else "")
