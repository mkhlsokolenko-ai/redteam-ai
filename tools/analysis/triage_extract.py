#!/usr/bin/env python3
"""
Red Team AI — экстрактор кандидатов под LLM-триаж (обобщённый по классам).

Готовит диверсифицированную по репозиториям выборку кандидатов заданного HIGH-класса
для триаж-слоя (REAL / FP / UNCERTAIN + severity + fix). Переиспользует детекторы из
coverage_scan (единый источник правды). Триаж превращает кандидатов в РАЗМЕЧЕННЫЕ
примеры — то, что двигает к обучению (bottleneck = разметка, не скрапинг).

Исключает files-sweep*.jsonl (пишутся конкурентно свипом) — читает только стабильные треки.

Запуск:  py tools/analysis/triage_extract.py --class b2c --sample 12 --max-per-repo 1
Выход:   data/analysis/triage_batch_<class>.jsonl
"""
from __future__ import annotations

import argparse
import glob
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "analysis"))
import coverage_scan as cs  # noqa: E402

SCRAPED = ROOT / "data" / "scraped"
OUT_DIR = ROOT / "data" / "analysis"
MAX_CHARS = 2600

# class_id -> (детектор, человекочитаемое имя)
CLASSES = {
    "b2c": (cs.det_route_no_auth, "Route handler без auth (broken access control)"),
    "d2": (cs.det_ssrf, "SSRF (URL из пользовательского ввода)"),
    "b3": (cs.det_service_role_client, "service_role в клиент-достижимом коде"),
    "b2": (lambda r: bool(cs.RX_IDOR.search(r["content_redacted"]) or
                          cs.RX_SUPA_EQ_CLIENT.search(r["content_redacted"])), "IDOR"),
    "d3": (cs.det_rag_ingest, "RAG ingest (poisoning surface)"),
    "d4": (cs.det_insecure_output, "Insecure LLM output -> sink"),
    # C-ветка (egress) — детектор ловит ИСПОЛЬЗОВАНИЕ; vuln решает LLM по чувствительности данных.
    "c1": (cs.det_embed_egress, "External embedding egress"),
    "c2": (cs.det_vector_egress, "Cloud vector-DB egress"),
    "c3": (cs.det_cloud_misconfig, "Cloud misconfig"),
    "d5": (cs.det_sysprompt_leak, "Secret in system prompt"),
    "b5": (cs.det_prompt_injection, "LLM prompt-injection surface"),
    "b7": (lambda r: bool(cs.RX_AGENT_TOOLS.search(r["content_redacted"])), "Agent tool definitions"),
    "b1": (cs.det_missing_rls, "Missing RLS (Supabase migration)"),
    "a3": (lambda r: bool(cs.RX_SQLI.search(r["content_redacted"])), "SQL injection"),
    "a5": (lambda r: bool(cs.RX_CMDI.search(r["content_redacted"])), "Command injection"),
}


def stable_files():
    """files*.jsonl кроме конкурентно пишущихся files-sweep*/files-myrepos*."""
    for f in sorted(glob.glob(str(SCRAPED / "files*.jsonl"))):
        name = Path(f).name
        if name.startswith("files-sweep") or "myrepos" in name:
            continue
        yield f


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--class", dest="cls", required=True, choices=sorted(CLASSES))
    ap.add_argument("--sample", type=int, default=12)
    ap.add_argument("--max-per-repo", type=int, default=1)
    ap.add_argument("--offset", type=int, default=0,
                    help="пропустить первые N диверсифицированных кандидатов (свежий батч)")
    args = ap.parse_args()

    det, name = CLASSES[args.cls]
    per_repo: dict[str, int] = {}
    picked, total, skipped = [], 0, 0
    for f in stable_files():
        for line in open(f, encoding="utf-8"):
            try:
                rec = json.loads(line)
            except Exception:
                continue
            if not det(rec):
                continue
            total += 1
            r = rec["repo"]
            if per_repo.get(r, 0) >= args.max_per_repo:
                continue
            per_repo[r] = per_repo.get(r, 0) + 1
            if skipped < args.offset:      # пропуск для свежего батча
                skipped += 1
                continue
            if len(picked) < args.sample:
                picked.append(rec)

    out = OUT_DIR / f"triage_batch_{args.cls}.jsonl"
    with out.open("w", encoding="utf-8") as fo:
        for rec in picked:
            fo.write(json.dumps({
                "repo": rec["repo"], "file_path": rec["file_path"],
                "language": rec["language"], "class": args.cls,
                "content": rec["content_redacted"][:MAX_CHARS],
                "truncated": len(rec["content_redacted"]) > MAX_CHARS,
            }, ensure_ascii=False) + "\n")

    print(f"class={args.cls} ({name}) | всего кандидатов: {total} | выборка: {len(picked)}")
    print(f"batch: {out}")


if __name__ == "__main__":
    main()
