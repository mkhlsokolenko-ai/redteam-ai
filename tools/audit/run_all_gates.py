#!/usr/bin/env python3
"""Единый прогон символьных гейтов ветки E + b8 по репозиторию → общие кандидаты для Экзекьютера.

Слой «SA генерит → LLM подтверждает»: детерминированные гейты (0 VRAM) дают кандидатов, каждый
идёт на триаж Экзекьютеру (triage_prompt). Встраивается в каскад рядом с Semgrep/CodeQL/coverage_scan.

  supply_gate    — supply-chain (e1..e5): slopesquat/typosquat/unpinned/known-mal/transitive
  isolation_gate — b8_sandbox_escape: broad-mount/privileged/host-ns/secret-mount/agent-bypass/escape-chain

CLI:
  python tools/audit/run_all_gates.py <repo_dir> [--registry] [--osv] [--json out.json]
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "supply"))
sys.path.insert(0, os.path.dirname(__file__))
import isolation_gate            # noqa: E402
import supply_gate               # noqa: E402


def run(repo_dir: str, use_registry: bool = False, use_osv: bool = False) -> dict:
    sup = supply_gate.scan_repo(repo_dir, use_registry, use_osv)
    iso = isolation_gate.scan_repo(repo_dir)
    # нормализуем: каждому кандидату — гейт-источник и промпт триажа
    out = []
    for c in sup["candidates"]:
        out.append({**c, "gate": "supply", "triage": supply_gate.triage_prompt(c)})
    for c in iso["candidates"]:
        out.append({**c, "gate": "isolation", "triage": isolation_gate.triage_prompt(c)})
    from collections import Counter
    return {
        "candidates": out, "total": len(out),
        "by_gate": {"supply": sup["total"], "isolation": iso["total"]},
        "by_class": dict(Counter(c["cls"] for c in out)),
        "by_severity": dict(Counter(c.get("severity", "n/a") for c in out)),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("repo_dir")
    ap.add_argument("--registry", action="store_true")
    ap.add_argument("--osv", action="store_true")
    ap.add_argument("--json")
    args = ap.parse_args()
    if not os.path.isdir(args.repo_dir):
        print(f"нет каталога: {args.repo_dir}", file=sys.stderr); sys.exit(2)
    res = run(args.repo_dir, args.registry, args.osv)
    print(f"gates: {res['total']} кандидатов · {res['by_gate']} · классы {res['by_class']}")
    for c in res["candidates"][:50]:
        sev = c.get("severity", "-")
        print(f"  [{c['gate']}/{c['cls']}·{sev}] {c['file']} — {c.get('why','')[:90]}")
    if args.json:
        json.dump(res, open(args.json, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
        print(f"→ {args.json}")


if __name__ == "__main__":
    main()
