#!/usr/bin/env python3
"""
Red Team AI — автономный свип big-пула (резюмируемый).

Догоняет пул кандидатов батчами: считает уже-скрейпленные репо (кросс-ран дедуп),
берёт следующий батч НЕ собранных MARGINAL-кандидатов, скрейпит его, повторяет —
пока пул не исчерпан или не достигнут --max-repos. Периодически пересчитывает coverage.

Полностью автономен (git-клоны + детекторы, без LLM). Можно оставить комп включённым:
  py tools/scraping/sweep_bigpool.py --batch 150 --max-repos 900

Резюмируемость: повторный запуск продолжит с места остановки (дедуп по уже-собранным).
Каждый батч пишет data/scraped/files-sweepN.jsonl; coverage читает все files*.jsonl.
"""
from __future__ import annotations

import argparse
import csv
import glob
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BIG_CSV = ROOT / "data" / "candidates" / "candidates-big-scored.csv"
SCRAPED = ROOT / "data" / "scraped"
CAND_DIR = ROOT / "data" / "candidates"
PY = sys.executable or "py"


def scraped_repos() -> set[str]:
    s = set()
    for f in glob.glob(str(SCRAPED / "files*.jsonl")):
        with open(f, encoding="utf-8") as fh:
            for line in fh:
                try:
                    s.add(json.loads(line)["repo"])
                except Exception:
                    pass
    return s


def load_pool(verdicts: set[str]) -> list[dict]:
    rows = [r for r in csv.DictReader(BIG_CSV.open(encoding="utf-8"))
            if r["verdict"] in verdicts]
    rows.sort(key=lambda r: -int(r["fit_score_/12"]))
    return rows


def next_batch_csv(rows: list[dict], batch_no: int) -> Path:
    path = CAND_DIR / f"candidates-sweep{batch_no}.csv"
    with path.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    return path


def run_coverage():
    print("== coverage refresh ==")
    subprocess.run([PY, str(ROOT / "tools" / "analysis" / "coverage_scan.py")],
                   cwd=str(ROOT))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--batch", type=int, default=150)
    ap.add_argument("--max-repos", type=int, default=900,
                    help="сколько НОВЫХ репо собрать за весь свип (стоп-лимит)")
    ap.add_argument("--verdicts", default="MARGINAL")
    ap.add_argument("--coverage-every", type=int, default=2,
                    help="пересчитывать coverage каждые N батчей (0 = только в конце)")
    args = ap.parse_args()

    verdicts = {v.strip() for v in args.verdicts.split(",") if v.strip()}
    pool = load_pool(verdicts)
    print(f"Big-пул ({verdicts}): {len(pool)} кандидатов. Цель свипа: +{args.max_repos} репо.")

    collected_new = 0
    batch_no = 1
    while collected_new < args.max_repos:
        done = scraped_repos()
        remaining = [r for r in pool if r["full_name"] not in done]
        if not remaining:
            print("Пул исчерпан — все кандидаты собраны.")
            break
        take = min(args.batch, args.max_repos - collected_new, len(remaining))
        batch = remaining[:take]
        csv_path = next_batch_csv(batch, batch_no)
        label = f"sweep{batch_no}"
        print(f"\n=== Батч {batch_no}: {take} репо (label {label}, "
              f"собрано за свип {collected_new}/{args.max_repos}) ===")
        rc = subprocess.run(
            [PY, str(ROOT / "tools" / "scraping" / "scrape_repos.py"),
             "--candidates", str(csv_path), "--label", label,
             "--verdicts", args.verdicts, "--limit", str(take)],
            cwd=str(ROOT),
        ).returncode
        if rc != 0:
            print(f"!! батч {batch_no} завершился с кодом {rc} — стоп.")
            break
        collected_new += take
        if args.coverage_every and batch_no % args.coverage_every == 0:
            run_coverage()
        batch_no += 1

    print(f"\n== СВИП ЗАВЕРШЁН: +{collected_new} репо за {batch_no-1} батчей ==")
    run_coverage()


if __name__ == "__main__":
    main()
