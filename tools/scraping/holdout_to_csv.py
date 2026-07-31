#!/usr/bin/env python3
"""
Red Team AI — мост: holdout_targets.jsonl (выход holdout_scout) → CSV в формате
scrape_repos.py. Нужен, потому что скаут пишет JSONL (source/repo/url/clone_url/…),
а скрапер читает candidates-*-scored.csv (full_name/html_url/verdict/…).

Свежие holdout-репо не проходят скоринг source_candidates (тот заточен под supabase-
фарм), поэтому verdict=TARGET/score=12 проставляем принудительно — отбор уже сделан
скаутом (дедуп против seen-set). Клон-URL берём как html_url; scrape_repos добавит .git.

Запуск:  py tools/scraping/holdout_to_csv.py
Выход:   data/candidates/candidates-holdout-scored.csv
"""
from __future__ import annotations
import csv, json, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
IN = ROOT / "data" / "candidates" / "holdout_targets.jsonl"
OUT = ROOT / "data" / "candidates" / "candidates-holdout-scored.csv"

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

COLS = ["full_name", "html_url", "verdict", "fit_score_/12", "stars",
        "license", "signal", "tier", "stack"]


def main():
    rows = [json.loads(l) for l in IN.open(encoding="utf-8") if l.strip()]
    with OUT.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=COLS)
        w.writeheader()
        for r in rows:
            sig = r.get("signal")
            w.writerow({
                "full_name": r["repo"],
                "html_url": r.get("url", r.get("clone_url", "")),
                "verdict": "TARGET",
                "fit_score_/12": 12,
                "stars": str(sig) if isinstance(sig, int) else "0",
                "license": "",
                "signal": r.get("source", ""),
                "tier": "holdout",
                "stack": r.get("sdk") or "",
            })
    print(f"[bridge] {len(rows)} репо → {OUT}")


if __name__ == "__main__":
    main()
