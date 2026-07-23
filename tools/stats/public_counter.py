#!/usr/bin/env python3
"""
Red Team AI — публичный счётчик для лендинга (social proof).

Считает агрегаты из наших реальных данных → JSON для строки на red-team.tech:
  «Red Team AI нашла N уязвимостей в M репозиториях»
  или «Проверено репо: M · файлов: F · найдено уязвимостей: N».

Честность: «уязвимости» = ПОДТВЕРЖДЁННЫЕ (verdict REAL/REAL_BAC), не сырые кандидаты и не FP.

Запуск:  py tools/stats/public_counter.py
Выход:   data/stats/public_counter.json (+ печать)
"""
from __future__ import annotations

import glob
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "data" / "stats"
OUT.mkdir(parents=True, exist_ok=True)


def scan_counts():
    repos, files = set(), 0
    for f in glob.glob(str(ROOT / "data" / "scraped" / "files*.jsonl")):
        if "myrepos" in f:
            continue
        for line in open(f, encoding="utf-8"):
            try:
                repos.add(json.loads(line)["repo"])
                files += 1
            except Exception:
                pass
    return len(repos), files


def vuln_counts():
    real, repos_with = 0, set()
    p = ROOT / "data" / "labeled" / "triaged.jsonl"
    if p.exists():
        for line in p.open(encoding="utf-8"):
            try:
                r = json.loads(line)
            except Exception:
                continue
            if r.get("verdict") in ("REAL", "REAL_BAC"):
                real += 1
                repos_with.add(r["repo"])
    return real, len(repos_with)


def main() -> None:
    repos, files = scan_counts()
    vulns, repos_with = vuln_counts()
    data = {
        "repos_scanned": repos,
        "files_scanned": files,
        "vulnerabilities_found": vulns,
        "repos_with_vulns": repos_with,
        # готовые строки для лендинга
        "headline_short": f"Red Team AI нашла {vulns} уязвимостей в {repos} репозиториях",
        "headline_counters": (f"Проверено репо: {repos} · файлов: {files:,} · "
                              f"найдено уязвимостей: {vulns}").replace(",", " "),
    }
    (OUT / "public_counter.json").write_text(
        json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(data, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
