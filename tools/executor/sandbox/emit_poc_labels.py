#!/usr/bin/env python3
"""
Запись execution-verified PoC-меток в датасет (высший уровень доверия, §0.5).

Метка от РЕАЛЬНОГО исполнения (PoC сработал/не сработал) — объективная истина, выше
мнения любой модели. Пишем в data/labeled/verified_poc.jsonl (провенанс execution-verified),
отдельно от e4-verified (мнение малой модели) и triaged (мнение Стратега).

Приоритет источников для обучения: execution-verified > e4-verified > triaged.

Вход:  JSON-строки результатов poc_c5.py (--result можно повторять) ИЛИ файл с ними.
Схема совместима с triaged.jsonl (build_dataset читает).
Запуск: py emit_poc_labels.py --class c5_public_share --result '{...}' --result '{...}'
        py emit_poc_labels.py --class c5_public_share --file poc_results.jsonl
"""
from __future__ import annotations
import argparse, json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "data" / "labeled" / "verified_poc.jsonl"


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


def to_label(res: dict, cls: str) -> dict | None:
    v = res.get("verdict")
    if v not in ("CONFIRMED", "REFUTED"):
        return None
    label = "vulnerable" if v == "CONFIRMED" else "safe"
    # для синтетик-апа repo/file_path = имя стенда (нет реального репо)
    app = res.get("app", "synthetic")
    return {
        "repo": f"synthetic-sandbox/{app}",
        "file_path": f"apps/{app}/app.py",
        "class": cls, "label": label, "verdict": v,
        "severity": "high" if label == "vulnerable" else "n/a",
        "justification": res.get("why", "") + f" | markers={res.get('leaked_markers')} "
                         f"x_robots={res.get('x_robots_tag')!r} status={res.get('http_status')}",
        "triage": "execution-verified",
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--class", dest="cls", required=True)
    ap.add_argument("--result", action="append", default=[], help="JSON-строка результата poc")
    ap.add_argument("--file", help="файл с JSON-строками результатов")
    args = ap.parse_args()

    results = []
    for s in args.result:
        results.append(json.loads(s))
    if args.file:
        for line in open(args.file, encoding="utf-8"):
            line = line.strip()
            if line:
                results.append(json.loads(line))

    existing = load_existing()
    added = 0
    for res in results:
        rec = to_label(res, args.cls)
        if not rec:
            continue
        key = f"{rec['repo']}::{rec['file_path']}::{rec['class']}"
        existing[key] = rec
        added += 1

    with OUT.open("w", encoding="utf-8") as f:
        for r in existing.values():
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    vuln = sum(1 for r in existing.values() if r["label"] == "vulnerable")
    safe = sum(1 for r in existing.values() if r["label"] == "safe")
    print(f"verified_poc.jsonl: обработано {added}; итого {len(existing)} "
          f"(vulnerable={vuln}, safe={safe})")
    print(f"-> {OUT}")


if __name__ == "__main__":
    main()
