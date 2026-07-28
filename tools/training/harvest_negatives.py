#!/usr/bin/env python3
"""
Red Team AI — офлайн-добор НЕГАТИВОВ для анти-коллапс баланса QLoRA-корпуса Стратега.

Проблема: корпус трейсов = ~100% позитивы (vuln=true) -> судья схлопывается в «всё уязвимо».
Живой фарм пишет neg-traces только «вперёд» (накопил лишь ~35). Но в метках уже лежат
СОТНИ HARD-негативов: (strateg_vuln=true И verifier=REFUTED) — выглядят уязвимо, но независимый
Верификатор-8B опроверг. Их bundle СТРОИЛСЯ при суде -> tree+blob осели в context_cache.

Этот скрипт ПЕРЕСОБИРАЕТ bundle из ТЁПЛОГО кэша (k1.gh занулён -> НОЛЬ gh-вызовов, фарм не
тормозится) и пишет negatives (vuln=false) в strateg_neg_traces_harvest.jsonl (матчит NEG_GLOB
сборщика корпуса). Судья/GPU НЕ нужны — вердикт уже известен (REFUTED).

Запуск: py tools/training/harvest_negatives.py [--limit N] [--cap-per-class N]
"""
from __future__ import annotations
import argparse, json, sys
from pathlib import Path
from collections import Counter, defaultdict

ROOT = Path(__file__).resolve().parents[2]
for sub in ("tools/context", "tools/analysis", "tools/cascade", "tools/training"):
    sys.path.insert(0, str(ROOT / sub))

import collect_env as k1        # noqa: E402
import dataflow_bundle as k2    # noqa: E402

# --- ГЛАВНОЕ: занулить gh => cache-only, ноль сети, ноль контенции с фармом ---
k1.gh = lambda *a, **kw: None

LABELS = [ROOT / "data/labeled/recall_pool_labels.jsonl",
          ROOT / "data/labeled/recall_pool_labels_deepseek.jsonl"]
NEG_OUT = ROOT / "data/training/strateg_neg_traces_harvest.jsonl"
POS_TRACES = ROOT / "data/training/strateg_traces.jsonl"
NEG_EXIST = list((ROOT / "data/training").glob("strateg_neg_traces*.jsonl"))
CACHE = ROOT / "data/context_cache"


def load_jsonl(p):
    try:
        return [json.loads(l) for l in open(p, encoding="utf-8") if l.strip()]
    except FileNotFoundError:
        return []


def tree_cached(repo: str) -> bool:
    return (CACHE / (repo.replace("/", "__") + ".tree.json")).exists()


def build_bundle(repo, fp):
    """Реплика recall_pool.build_bundle, но cache-only (k1.gh занулён)."""
    b = k2.build_bundle(repo, fp)
    env = k1.collect(repo, fp)
    return k2.bundle_text(b) + "\n\n=== ОКРУЖЕНИЕ ===\n" + env.get("context_summary", "")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=0, help="0=без лимита")
    ap.add_argument("--cap-per-class", type=int, default=30)
    ap.add_argument("--min-bundle", type=int, default=400, help="мин. длина bundle (отсев пустых)")
    args = ap.parse_args()

    rows = []
    for p in LABELS:
        rows += load_jsonl(p)
    # HARD-негативы: Стратег сказал vuln, Верификатор ОПРОВЕРГ
    hard = [r for r in rows if r.get("strateg_vuln") and not r.get("agree")]

    # исключаем ключи, уже лежащие как позитивы или уже добытые негативы
    pos_keys = {(r.get("repo"), r.get("file_path"), r.get("class")) for r in load_jsonl(POS_TRACES)}
    neg_keys = set()
    for p in NEG_EXIST:
        for r in load_jsonl(p):
            neg_keys.add((r.get("repo"), r.get("file_path"), r.get("class")))

    seen = set()
    per_cls = Counter()
    written = 0
    skipped_cold = skipped_thin = skipped_dup = 0
    stats = defaultdict(int)

    NEG_OUT.parent.mkdir(parents=True, exist_ok=True)
    with NEG_OUT.open("a", encoding="utf-8") as out:
        for r in hard:
            repo, fp, cls = r.get("repo"), r.get("file_path"), r.get("class")
            key = (repo, fp, cls)
            if key in seen or key in pos_keys or key in neg_keys:
                skipped_dup += 1
                continue
            seen.add(key)
            if per_cls[cls] >= args.cap_per_class:
                continue
            if not tree_cached(repo):
                skipped_cold += 1
                continue
            try:
                bundle = build_bundle(repo, fp)
            except Exception:
                skipped_thin += 1
                continue
            if len(bundle) < args.min_bundle:
                skipped_thin += 1
                continue
            rec = {"repo": repo, "file_path": fp, "class": cls,
                   "bundle": bundle[:12000], "vuln": False,
                   "reason": (r.get("strateg_reason") or "")[:300],
                   "judge": "harvest-refuted", "refuted_by": "verifier-8b"}
            out.write(json.dumps(rec, ensure_ascii=False) + "\n")
            out.flush()
            per_cls[cls] += 1
            written += 1
            stats[cls] += 1
            if args.limit and written >= args.limit:
                break

    print(f"HARD-негативов доступно: {len(hard)}")
    print(f"ЗАПИСАНО негативов: {written} -> {NEG_OUT.name}")
    print(f"  пропущено: cache-cold {skipped_cold} | тонкий/ошибка {skipped_thin} | дубль/позитив {skipped_dup}")
    print(f"  по классам: {dict(sorted(stats.items(), key=lambda x: -x[1]))}")


if __name__ == "__main__":
    main()
