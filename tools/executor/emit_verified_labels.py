#!/usr/bin/env python3
"""
Red Team AI — запись E4-verified меток в датасет (анти-коллапс §0.5).

ТОЛЬКО метки от независимого верификатора (CONFIRMED->vulnerable, REFUTED->safe)
идут в датасет как ground truth. UNCERTAIN/ERR НЕ пишем (не доказано статически).
Пишем в ОТДЕЛЬНЫЙ источник data/labeled/verified_e4.jsonl (провенанс triage=e4-verified),
НЕ в triaged.jsonl (там мнения Стратега, ~60-70% шум по спот-чеку).

Схема совместима с triaged.jsonl (build_dataset её читает):
  {repo, file_path, class, label, verdict, severity, justification, triage}

Вход:  один или несколько *_e4_verify.json (--class задаёт класс метки)
Выход (append, дедуп по repo::file_path::class): data/labeled/verified_e4.jsonl
Запуск: py tools/executor/emit_verified_labels.py data/ab_test/c5_e4_verify.json --class c5_public_share
"""
from __future__ import annotations
import argparse, json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "data" / "labeled" / "verified_e4.jsonl"


def load_existing() -> dict:
    m = {}
    if OUT.exists():
        for line in OUT.open(encoding="utf-8"):
            try:
                r = json.loads(line)
            except Exception:
                continue
            m[f"{r['repo']}::{r['file_path']}::{r.get('class')}"] = r
    return m


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("inputs", nargs="+", help="*_e4_verify.json")
    ap.add_argument("--class", dest="cls", required=True)
    args = ap.parse_args()

    existing = load_existing()
    added = updated = skipped = 0
    for inp in args.inputs:
        rows = json.load(open(inp, encoding="utf-8"))
        for r in rows:
            v = r["verdict"]
            if v not in ("CONFIRMED", "REFUTED"):
                skipped += 1
                continue
            label = "vulnerable" if v == "CONFIRMED" else "safe"
            # цитата-обоснование из условий
            ev = []
            for c, d in (r.get("conditions") or {}).items():
                e = str(d.get("evidence") or "")
                if e and "нет в bundle" not in e.lower():
                    ev.append(f"{c}={d.get('holds')}: {e[:120]}")
            rec = {
                "repo": r["repo"], "file_path": r["file_path"], "class": args.cls,
                "label": label, "verdict": v,
                "severity": "high" if label == "vulnerable" else "n/a",
                "justification": r.get("why", "") + " || " + " ; ".join(ev[:5]),
                "triage": "e4-verified",
            }
            key = f"{rec['repo']}::{rec['file_path']}::{rec['class']}"
            if key in existing:
                if existing[key].get("label") != label:
                    existing[key] = rec
                    updated += 1
                else:
                    skipped += 1
            else:
                existing[key] = rec
                added += 1

    with OUT.open("w", encoding="utf-8") as f:
        for r in existing.values():
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    vuln = sum(1 for r in existing.values() if r["label"] == "vulnerable")
    safe = sum(1 for r in existing.values() if r["label"] == "safe")
    print(f"verified_e4.jsonl: +{added} новых, {updated} обновл., {skipped} пропущ.")
    print(f"итого меток: {len(existing)} (vulnerable={vuln}, safe={safe})")
    print(f"-> {OUT}")


if __name__ == "__main__":
    main()
