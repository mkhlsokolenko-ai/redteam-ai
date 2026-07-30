#!/usr/bin/env python3
"""
Red Team AI — сборка ПУБЛИКУЕМОГО held-out тест-сета для открытого бенча (bench_models.py).

Зачем отдельно от train/val: бенч честен только если тест-сет НЕ пересекается с обучением —
иначе наш каскад «сдаёт экзамен, который сам писал». Даём двойной guard:
  1) по sha кода (4000-окно, паритет с корпусом) — жёсткий: точные файлы train/val выкидываем;
  2) по РЕПОЗИТОРИЮ — сильный: любой файл из репо, что дал хоть один train/val-пример,
     исключаем целиком (иначе near-dup из того же репо = утечка стиля).

Два режима источника:
  A. «Вырезка» — pool == ref-pool == data/scraped: repo-disjoint срез из той же природы.
  B. «Свежие репо» — pool = свежий скрап НОВЫХ репо, ref-pool = data/scraped: gold для публикации,
     guard всё равно ловит случайные пересечения.

ЧЕСТНОСТЬ МЕТОК: черновые метки = coverage_scan (что ловит regex) → это ДРАФТ, не gold.
Финальный gold-лейбл теста НЕ должен ставиться нашим же Стратегом/Верификатором (иначе бенч
циркулярен в нашу пользу). Драфт идёт на НЕЗАВИСИМУЮ ревизию (человек), после чего становится
gold. Каждая запись помечена needs_review=true и label_source="detector-draft".

Запуск (режим A, вырезка repo-disjoint):
  py tools/bench/build_holdout.py --per-class 40 --neg 300 \
     --out data/bench/holdout.draft.jsonl --manifest data/bench/holdout_manifest.md
"""
from __future__ import annotations
import argparse, collections, glob, json, random, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "training"))
import build_surface_dataset_par as bd  # SURFACE, sha, _safe, MAX_CODE, SEED, stable_files

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass


def norm(code: str) -> str:
    return (code or "")[:bd.MAX_CODE].strip()


def corpus_shas(train: Path, val: Path) -> set:
    """sha(code) всех train+val примеров (user-контент = code[:MAX_CODE])."""
    keys = set()
    for p in (train, val):
        if not p or not p.exists():
            continue
        for line in open(p, encoding="utf-8"):
            line = line.strip()
            if not line:
                continue
            r = json.loads(line)
            code = r["messages"][1]["content"] if "messages" in r else r.get("code", "")
            keys.add(bd.sha(norm(code)))
    return keys


def shards(pool_glob: str):
    return [f for f in sorted(glob.glob(pool_glob)) if "myrepos" not in f]


def repos_used(ref_glob: str, corpus: set) -> set:
    """Репозитории, чей ХОТЬ ОДИН файл попал в корпус → исключаем целиком (repo-guard)."""
    used = set()
    for f in shards(ref_glob):
        for line in open(f, encoding="utf-8"):
            try:
                r = json.loads(line)
            except Exception:
                continue
            code = norm(r.get("content_redacted"))
            if code and bd.sha(code) in corpus:
                if r.get("repo"):
                    used.add(r["repo"])
    return used


def draft_labels(code: str, r: dict) -> list:
    rec = {"content_redacted": code, "file_path": r.get("file_path", ""),
           "language": r.get("language", ""), "repo": r.get("repo", "")}
    return sorted(c for c, det in bd.SURFACE.items() if bd._safe(det, rec))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pool", default=str(bd.SCRAPED / "files*.jsonl"), help="источник кандидатов")
    ap.add_argument("--ref-pool", default=str(bd.SCRAPED / "files*.jsonl"),
                    help="пул для вывода repos_used (по умолчанию = обучающий data/scraped)")
    ap.add_argument("--train", default=str(bd.OUT / "surface_train.jsonl"))
    ap.add_argument("--val", default=str(bd.OUT / "surface_val.jsonl"))
    ap.add_argument("--per-class", type=int, default=40, help="целевой пол позитивов на класс")
    ap.add_argument("--neg", type=int, default=300, help="сколько чистых негативов (classes=[])")
    ap.add_argument("--no-repo-guard", action="store_true", help="выключить guard по репозиторию (НЕ рекомендуется)")
    ap.add_argument("--out", default="data/bench/holdout.draft.jsonl")
    ap.add_argument("--manifest", default="data/bench/holdout_manifest.md")
    args = ap.parse_args()

    random.seed(bd.SEED)
    corpus = corpus_shas(Path(args.train), Path(args.val))
    print(f"[guard] корпус-sha (train+val): {len(corpus)}")
    used = set() if args.no_repo_guard else repos_used(args.ref_pool, corpus)
    print(f"[guard] repos_used (исключаем целиком): {len(used)}")

    per_target = args.per_class
    pos_cnt = collections.Counter()
    kept_pos, kept_neg = [], []
    seen = set()
    n_scan = n_sha = n_repo = n_dup = n_empty = 0

    for f in shards(args.pool):
        for line in open(f, encoding="utf-8"):
            try:
                r = json.loads(line)
            except Exception:
                continue
            n_scan += 1
            code = norm(r.get("content_redacted"))
            if not code:
                n_empty += 1
                continue
            k = bd.sha(code)
            if k in corpus:
                n_sha += 1
                continue
            if r.get("repo") in used:
                n_repo += 1
                continue
            if k in seen:
                n_dup += 1
                continue
            labels = draft_labels(code, r)
            rec = {"code": code, "file_path": r.get("file_path", ""), "repo": r.get("repo", ""),
                   "language": r.get("language", ""), "classes": labels,
                   "label_source": "detector-draft", "needs_review": True}
            if labels:
                if any(pos_cnt[c] < per_target for c in labels):  # держим, пока хоть один класс не добрал
                    seen.add(k)
                    for c in labels:
                        pos_cnt[c] += 1
                    kept_pos.append(rec)
            elif len(kept_neg) < args.neg:
                seen.add(k)
                kept_neg.append(rec)

    out_rows = kept_pos + kept_neg
    random.shuffle(out_rows)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fo:
        for rec in out_rows:
            fo.write(json.dumps(rec, ensure_ascii=False) + "\n")

    # --- манифест (документируем состав + guard, честно про статус меток) ---
    short = [c for c in sorted(bd.SURFACE) if pos_cnt[c] < per_target]
    repos = sorted({r["repo"] for r in out_rows if r["repo"]})
    lines = [
        "# Held-out тест-сет — манифест",
        "",
        f"- всего записей: **{len(out_rows)}** (позитивов {len(kept_pos)} + негативов {len(kept_neg)})",
        f"- уникальных репозиториев: **{len(repos)}**",
        f"- источник (pool): `{args.pool}`; ref-pool (guard): `{args.ref_pool}`",
        "",
        "## Guard (disjoint от обучения)",
        f"- отсканировано записей: {n_scan}",
        f"- исключено по sha (точное совпадение с train/val): **{n_sha}**",
        f"- исключено по репозиторию (repo контрибутил в корпус): **{n_repo}**"
        + ("  _(repo-guard ВЫКЛ)_" if args.no_repo_guard else ""),
        f"- дублей в held-out отброшено: {n_dup}; пустых: {n_empty}",
        "",
        "## Позитивы по классам (цель {}/класс)".format(per_target),
        "",
        "| класс | в held-out |",
        "|---|---:|",
    ]
    for c in sorted(bd.SURFACE, key=lambda c: pos_cnt[c]):
        lines.append(f"| {c} | {pos_cnt[c]} |")
    lines += [
        "",
        "## ⚠️ Статус меток",
        "",
        "Метки — **черновые** (`label_source=detector-draft`, `needs_review=true`): это то, что",
        "ловит coverage_scan (regex-поверхность). Для публикуемого gold нужна **НЕЗАВИСИМАЯ**",
        "ревизия (человек), НЕ нашим Стратегом/Верификатором — иначе бенч циркулярен в нашу пользу.",
        "Прогон bench_models.py на драфте = **смоук-тест пайплайна**, не финальные цифры.",
    ]
    if short:
        lines += ["", f"**Недобор (пул беден):** {', '.join(short)} — реальный supply-лимит, "
                      "добираем скрапом/Мутантом или помечаем как rare в отчёте."]
    Path(args.manifest).write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"[held-out] → {args.out} ({len(out_rows)} записей; "
          f"guard: -{n_sha} sha, -{n_repo} repo)")
    print(f"[manifest] → {args.manifest}")
    if short:
        print(f"[warn] недобор по классам: {short}")


if __name__ == "__main__":
    main()
