#!/usr/bin/env python3
"""
Red Team AI — свод Фазы 1: сравнение адаптеров Гончей на held-out ГЕЙТ-ВЬЮ.

Гончая — это recall-гейт: её задача НЕ пропустить уязвимую поверхность (recall),
не заваливая каскад мусором (load = ложные срабатывания). F1 переоценивает
precision, который гейту не нужен (precision восстанавливает каскад ниже).

Читает data/bench/models/Red_Team-*.json (вывод bench_models.score) и печатает:
  exact | macroF1(all/classic/ai) | macro-RECALL | LOAD(ср. FP/пример) | miss-классы
Ранжирует по (macro-recall desc, load asc).
"""
from __future__ import annotations
import json, glob, sys
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

ROOT = Path(__file__).resolve().parents[2]
MODELS = ROOT / "data/bench/models"
CLASSIC = {"a3_sqli","a5_cmdi","b1_missing_rls","b2_idor","b2c_route_no_auth",
           "b3_service_role_client","c3_cloud_misconfig","c5_public_share","d2_ssrf"}


def load_runs():
    runs = []
    for p in sorted(glob.glob(str(MODELS / "Red_Team-*.json"))):
        try:
            r = json.load(open(p, encoding="utf-8"))
        except Exception:
            continue
        if "per_class" not in r:
            continue
        runs.append(r)
    return runs


def gate_view(r):
    per = r["per_class"]
    n = r["n"]
    # классы, у которых в held-out ЕСТЬ позитивы (tp+fn>0) — по ним меряем recall
    present = [c for c, m in per.items() if (m["tp"] + m["fn"]) > 0]
    rec = {c: per[c]["R"] for c in present}
    macro_rec = round(sum(rec.values()) / max(1, len(present)), 3)
    macro_rec_classic = round(sum(rec[c] for c in present if c in CLASSIC) /
                              max(1, len([c for c in present if c in CLASSIC])), 3)
    macro_rec_ai = round(sum(rec[c] for c in present if c not in CLASSIC) /
                         max(1, len([c for c in present if c not in CLASSIC])), 3)
    total_fp = sum(m["fp"] for m in per.values())
    load = round(total_fp / max(1, n), 3)  # ложные класс-срабатывания на пример
    # классы, где recall=0 (полный промах гейта)
    missed = sorted(c for c in present if rec[c] == 0.0)
    return {
        "tag": r["tag"].replace("Red_Team-", ""),
        "exact": r["exact_match"], "mF1_all": r["macro_F1_all"],
        "mF1_cl": r["macro_F1_classic"], "mF1_ai": r["macro_F1_ai_native"],
        "mRec": macro_rec, "mRec_cl": macro_rec_classic, "mRec_ai": macro_rec_ai,
        "load": load, "fp": total_fp, "missed": missed, "n": n,
    }


def main():
    runs = [gate_view(r) for r in load_runs()]
    if not runs:
        print("нет прогонов Red_Team-*.json в", MODELS); return
    # ранжирование гейта: сначала recall (не пропустить), потом load (не завалить)
    runs.sort(key=lambda x: (-x["mRec"], x["load"]))
    n = runs[0]["n"]
    print(f"\n=== ФАЗА 1: адаптеры Гончей на held-out (n={n}) — ГЕЙТ-ВЬЮ ===")
    print("ранж: macro-RECALL ↓ (не пропустить), затем LOAD ↑ (не завалить каскад)\n")
    hdr = f"{'adapter':<10} {'exact':>5} {'mF1all':>6} {'mF1cl':>6} {'mF1ai':>6}  {'mREC':>5} {'REC_cl':>6} {'REC_ai':>6}  {'LOAD':>5} {'FP':>4}"
    print(hdr); print("-" * len(hdr))
    for x in runs:
        print(f"{x['tag']:<10} {x['exact']:>5} {x['mF1_all']:>6} {x['mF1_cl']:>6} {x['mF1_ai']:>6}  "
              f"{x['mRec']:>5} {x['mRec_cl']:>6} {x['mRec_ai']:>6}  {x['load']:>5} {x['fp']:>4}")
    print("\nмиссы (recall=0 по классам с позитивами):")
    for x in runs:
        print(f"  {x['tag']:<10} {', '.join(x['missed']) if x['missed'] else '—'}")
    best = runs[0]
    print(f"\n[выбор] лучший гейт = {best['tag']} (macro-recall={best['mRec']}, load={best['load']})")


if __name__ == "__main__":
    main()
