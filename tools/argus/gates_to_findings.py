#!/usr/bin/env python3
"""Адаптер: символьные гейты (supply/isolation) → Semgrep-совместимый findings-json для Аргус-harvest.

Замыкает новые векторы (ветка E supply-chain + b8 sandbox-escape) в датасетный маховик: гейты дают
кандидатов → этот адаптер приводит их к формату Semgrep (`{results:[...]}`) → argus_harvest --findings
→ Экзекьютер судит → confirmed real-seeds с lineage → Мутант → ретрейн (argus_cycle).

⚠️ ИНТЕГРАЦИЯ (для реального прогона на боксе):
  1. Экзекьютер-сервис должен слушать :8904 (serve_executor.py) — сейчас на GPU-боксе.
  2. В argus_harvest.load_candidates фильтр `p.endswith(CODE_EXT)` НЕ пропускает манифесты/конфиги —
     добавить расширения (package.json/requirements.txt/*.yml/Dockerfile/*.service) в CODE_EXT ИЛИ
     кормить этот json с флагом обхода. (config-кандидаты b8/E — не .py/.js.)

CLI:
  python tools/argus/gates_to_findings.py <repo_dir> --out gates_findings.json [--registry] [--osv]
  python tools/argus/argus_harvest.py --findings gates_findings.json --executor-url http://127.0.0.1:8904
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "audit"))
import run_all_gates            # noqa: E402


def to_semgrep(res: dict) -> dict:
    """Кандидаты гейтов → Semgrep results-формат (path/check_id/start.line/extra.metadata.class)."""
    results = []
    for c in res["candidates"]:
        results.append({
            "check_id": f"{c.get('gate', 'gate')}.{c.get('tag', c['cls'])}",
            "path": c["file"],
            "start": {"line": max(1, int(c.get("line") or 1))},
            "end": {"line": max(1, int(c.get("line") or 1))},
            "extra": {
                "message": c.get("why", ""),
                "severity": c.get("severity", "WARNING"),
                "metadata": {"class": c["cls"], "gate": c.get("gate"), "tag": c.get("tag"),
                             "why": c.get("why"), "sink": c.get("sink")},
                "lines": c.get("sink", ""),
            },
        })
    return {"results": results, "_gate_summary": {"by_class": res.get("by_class"), "total": res.get("total")}}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("repo_dir")
    ap.add_argument("--out", default="gates_findings.json")
    ap.add_argument("--registry", action="store_true")
    ap.add_argument("--osv", action="store_true")
    a = ap.parse_args()
    if not os.path.isdir(a.repo_dir):
        print(f"нет каталога: {a.repo_dir}", file=sys.stderr); sys.exit(2)
    res = run_all_gates.run(a.repo_dir, a.registry, a.osv)
    sg = to_semgrep(res)
    json.dump(sg, open(a.out, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    print(f"gates-to-semgrep: {len(sg['results'])} results, classes {res['by_class']}, out={a.out}")


if __name__ == "__main__":
    main()
