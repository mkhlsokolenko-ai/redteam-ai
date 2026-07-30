#!/usr/bin/env python3
"""
Red Team AI — Фаза 1a: локальный майнинг кандидатов под 6 пробелов Верификатора.

Верификатор обучен на 11/17 классов. Пробелы:
  classic  → a5_cmdi, b1_missing_rls, b3_service_role_client, c3_cloud_misconfig  (Слой 2, real)
  ai-native→ b5_prompt_injection, b8_sandbox_escape                              (Слой 1, gold PoC)

Этот скрипт — ЧИСТО ЛОКАЛЬНЫЙ (без сети, без бокса): сканирует пул data/scraped/files*.jsonl
детекторами bd.SURFACE, собирает кандидатов с диверсити по репо, подтверждает supply и
выкладывает seed-список для последующей сборки bundle'ов (K1/K2 — уже сетевой шаг).

НЕ ходит в GitHub/deepseek. НЕ трогает бокс. Детерминирован (SEED из билдера).

Выход: data/labeled/verifier_gap_candidates.jsonl {class,repo,file_path,language,code_sha,content_redacted}
       + консольный отчёт supply по классам.
Запуск: py tools/analysis/mine_verifier_gaps.py --per-class 60
"""
from __future__ import annotations
import argparse, collections, glob, json, random, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "training"))
import build_surface_dataset_par as bd  # SURFACE, sha, _safe, MAX_CODE, SEED, SCRAPED

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

CLASSIC_GAPS = ["a5_cmdi", "b1_missing_rls", "b3_service_role_client", "c3_cloud_misconfig"]
AI_GAPS = ["b5_prompt_injection", "b8_sandbox_escape"]
ALL_GAPS = CLASSIC_GAPS + AI_GAPS


def norm(code: str) -> str:
    return (code or "")[:bd.MAX_CODE].strip()


def shards():
    return [f for f in sorted(glob.glob(str(bd.SCRAPED / "files*.jsonl"))) if "myrepos" not in f]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-class", type=int, default=60, help="целевой добор кандидатов на класс")
    ap.add_argument("--max-per-repo", type=int, default=2, help="диверсити: макс кандидатов из одного репо")
    ap.add_argument("--classes", help="через запятую (по умолчанию все 6 пробелов)")
    ap.add_argument("--out", default="data/labeled/verifier_gap_candidates.jsonl")
    args = ap.parse_args()

    classes = args.classes.split(",") if args.classes else ALL_GAPS
    for c in classes:
        if c not in bd.SURFACE:
            sys.exit(f"нет детектора для класса {c} в bd.SURFACE")
    dets = {c: bd.SURFACE[c] for c in classes}

    rng = random.Random(bd.SEED)
    raw = {c: [] for c in classes}          # все совпадения (сырые)
    seen_sha = {c: set() for c in classes}
    n_scan = 0
    cap = args.per_class * 10               # запас под диверсити-семплинг

    for f in shards():
        if all(len(raw[c]) >= cap for c in classes):
            break
        for line in open(f, encoding="utf-8"):
            n_scan += 1
            if n_scan % 40000 == 0:
                print(f"  ...{n_scan} сканировано, сырых: "
                      f"{ {c: len(raw[c]) for c in classes} }", flush=True)
            try:
                r = json.loads(line)
            except Exception:
                continue
            code = norm(r.get("content_redacted"))
            if not code:
                continue
            rec = dict(r)
            rec["content_redacted"] = code
            for c in classes:
                if len(raw[c]) >= cap:
                    continue
                k = bd.sha(code)
                if k in seen_sha[c]:
                    continue
                if bd._safe(dets[c], rec):
                    seen_sha[c].add(k)
                    raw[c].append({"class": c, "repo": r.get("repo", ""),
                                   "file_path": r.get("file_path", ""),
                                   "language": r.get("language", ""),
                                   "code_sha": k, "content_redacted": code})

    # диверсити по репо + добор до per-class
    picked = []
    supply = {}
    for c in classes:
        rng.shuffle(raw[c])
        per_repo = collections.Counter()
        got = []
        for r in raw[c]:
            if per_repo[r["repo"]] >= args.max_per_repo:
                continue
            per_repo[r["repo"]] += 1
            got.append(r)
            if len(got) >= args.per_class:
                break
        supply[c] = {"raw": len(raw[c]), "picked": len(got),
                     "repos": len(per_repo)}
        picked.extend(got)

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as fo:
        for r in picked:
            fo.write(json.dumps(r, ensure_ascii=False) + "\n")

    print(f"\n=== Supply-разведка (отсканировано {n_scan}) ===")
    print(f"{'класс':24} {'сырых':>6} {'отобр':>6} {'репо':>5}  трек")
    for c in classes:
        trk = "ai-native🎯" if c in AI_GAPS else "classic"
        s = supply[c]
        flag = "  ⚠️НЕДОБОР" if s["picked"] < args.per_class else ""
        print(f"{c:24} {s['raw']:>6} {s['picked']:>6} {s['repos']:>5}  {trk}{flag}")
    print(f"\n-> {out} ({len(picked)} кандидатов)")
    thin = [c for c in classes if supply[c]["picked"] < args.per_class]
    if thin:
        print(f"[вывод] недобор: {thin} — для gold b5/b8 это ожидаемо (пишем PoC-апы), "
              f"для classic недобор = сигнал расширить скрап/детектор.")


if __name__ == "__main__":
    main()
