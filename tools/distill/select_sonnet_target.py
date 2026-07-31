#!/usr/bin/env python3
"""
Red Team AI — отбор ЦЕЛИ для третьего судьи (Sonnet-4.6, decorrelation §0.5).

Идея юзера (2026-07-31): Sonnet — дорогой независимый арбитр. Не жечь его на весь
пул (22566 осуждённых / 360k сырых). Звать ТОЛЬКО там, где два дешёвых судьи
(Стратег-32B XOR deepseek-chat) дают высокоинформативный сигнал:

  disagree     — оба учителя судили один sha, но РАЗОШЛИСЬ (strateg.vuln XOR deepseek.vuln).
                 Классический tie-break: третий голос ломает ничью.
  ds_only_pos  — deepseek флагнул POS, а Стратег этот sha НЕ судил (нет в его пуле).
                 Одиночный POS без второго мнения — Sonnet его подтверждает/отклоняет.

Оба множества = максимум information-gain на вызов. Both-POS уже GOLD (третий не нужен),
both-NEG уже HARDNEG (третий бесполезен) — их НЕ берём (экономия биллинга).

Код джойнится из candidates_distill.jsonl (source-of-truth: {sha,code,...} по всем
кандидатам). sha без кода в пуле — пропускаем с логом (не молча).

Выход: sonnet_target.jsonl со схемой-контрактом sonnet_label.py:
  {sha, file_path, weak_class, code, repo, language, src}  где src ∈ {disagree, ds_only_pos}
"""
from __future__ import annotations
import argparse, json, sys
from pathlib import Path


def load_verdicts(p: Path):
    d = {}
    if not p.exists():
        sys.exit(f"нет файла: {p}")
    for line in open(p, encoding="utf-8"):
        line = line.strip()
        if line:
            r = json.loads(line)
            d[r["sha"]] = r
    return d


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default="data/distill")
    ap.add_argument("--pool", default="data/distill/candidates_distill.jsonl",
                    help="source-of-truth с кодом по всем sha")
    ap.add_argument("--out", default="data/distill/sonnet_target.jsonl")
    args = ap.parse_args()
    d = Path(args.dir)

    strateg = load_verdicts(d / "verdicts_strateg.jsonl")
    deepseek = load_verdicts(d / "verdicts_deepseek.jsonl")
    both = set(strateg) & set(deepseek)

    disagree = {s for s in both if bool(strateg[s]["vuln"]) != bool(deepseek[s]["vuln"])}
    ds_only_pos = {s for s in (set(deepseek) - set(strateg)) if bool(deepseek[s]["vuln"])}
    src_of = {}
    for s in disagree:
        src_of[s] = "disagree"
    for s in ds_only_pos:
        src_of.setdefault(s, "ds_only_pos")
    target = set(src_of)
    print(f"[sel] disagree={len(disagree)}  ds_only_pos={len(ds_only_pos)}  "
          f"ЦЕЛЬ(уник)={len(target)}", file=sys.stderr, flush=True)

    # джойн кода из пула (стримом — файл ~124МБ)
    found, out = {}, []
    pool = Path(args.pool)
    if not pool.exists():
        sys.exit(f"нет пула с кодом: {pool}")
    for line in open(pool, encoding="utf-8"):
        line = line.strip()
        if not line:
            continue
        try:
            r = json.loads(line)
        except Exception:
            continue
        sha = r.get("sha")
        if sha in target and sha not in found and r.get("code"):
            found[sha] = True
            out.append({"sha": sha, "file_path": r.get("file_path", ""),
                        "weak_class": r.get("weak_class", ""), "code": r["code"],
                        "repo": r.get("repo", ""), "language": r.get("language", ""),
                        "src": src_of[sha]})

    missing = target - set(found)
    Path(args.out).write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in out) + "\n", encoding="utf-8")

    from collections import Counter
    by_src = Counter(r["src"] for r in out)
    by_cls = Counter(r["weak_class"] for r in out)
    print(f"[sel] с кодом: {len(out)}  |  БЕЗ кода (пропущено): {len(missing)}", file=sys.stderr)
    print(f"[sel] по источнику: {dict(by_src)}", file=sys.stderr)
    print("[sel] по классам:", file=sys.stderr)
    for cls, n in by_cls.most_common():
        print(f"       {cls:26s} {n}", file=sys.stderr)
    if missing:
        print(f"[sel] ВНИМАНИЕ: {len(missing)} sha без кода в пуле — не размечены "
              f"(no silent cap)", file=sys.stderr)
    print(f"[out] {args.out}  ({len(out)})", file=sys.stderr)


if __name__ == "__main__":
    main()
