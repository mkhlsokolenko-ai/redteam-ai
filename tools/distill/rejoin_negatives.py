#!/usr/bin/env python3
"""
Red Team AI — RE-JOIN классика-негативов старого слепого судьи → код из пула → пересуд.

Идея юзера (2026-08): DeepSeek судил классику слепо (SQLi recall 0.29 → пропустил ~71%
реальных позитивов). Его классика-НЕГАТИВЫ = золотая жила пропущенных меток. Пересудить
их код-специалистами (consensus_route ROUTE) = самый дешёвый supply (не добывать, а
пересудить УЖЕ собранное правильным судьёй). ~$7 за потенц. 300-600 меток.

Блокер: вердикт-файлы хранят ТОЛЬКО sha, без кода. Этот скрипт re-join'ит sha→код из
пула (data/scraped/files*.jsonl по content_sha256) → candidates.jsonl для consensus_route.

Дедуп: исключаем sha уже в consensus_bank (вдруг позже подтверждён) — не пересуживаем.

Запуск (CPU, локально):
  py tools/distill/rejoin_negatives.py \
     --verdicts data/distill/verdicts_deepseek.jsonl \
     --classes a3_sqli a5_cmdi b2_idor b2c_route_no_auth \
     --out data/distill/reclassic_candidates.jsonl
"""
from __future__ import annotations
import argparse, glob, json, collections, sys
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8")  # Windows-консоль cp1251 не тянет кириллицу/юникод
except Exception:
    pass

MAXC = 12000  # окно кода (паритет с судьями/gold_similarity)


def _iter(p):
    if not Path(p).exists():
        return
    for line in open(p, encoding="utf-8"):
        line = line.strip()
        if line:
            try:
                yield json.loads(line)
            except Exception:
                continue


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--verdicts", nargs="+", required=True,
                    help="вердикт-файлы старого судьи (sha+weak_class+vuln)")
    ap.add_argument("--classes", nargs="+", required=True,
                    help="классы для пересуда (обычно классика)")
    ap.add_argument("--pool", default="data/scraped/files*.jsonl")
    ap.add_argument("--bank", default="data/distill/consensus_bank.jsonl",
                    help="исключить уже-в-банке sha")
    ap.add_argument("--sample", type=int, default=0,
                    help="кап негативов НА КЛАСС (0=все). Для дешёвого диагност-теста.")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    want = set(args.classes)

    # 1) собираем sha НЕГАТИВОВ нужных классов → нужный weak_class на sha
    #    (если один sha помечен разными классами — берём первый негативный)
    target = {}   # sha -> weak_class
    seen_pos = set()
    for vf in args.verdicts:
        for r in _iter(vf):
            c = r.get("weak_class"); s = r.get("sha")
            if c not in want or not s:
                continue
            if r.get("vuln"):
                seen_pos.add(s)          # где-то уже позитив — не негатив
            elif s not in target:
                target[s] = c
    # sha, что хоть раз позитивны — не пересуживаем (уже знаем что vuln)
    for s in seen_pos:
        target.pop(s, None)

    # 2) исключаем уже-в-банке
    bank = {r["sha"] for r in _iter(args.bank) if r.get("sha")}
    before = len(target)
    for s in bank:
        target.pop(s, None)
    print(f"[rejoin] негатив-sha классов {sorted(want)}: {before}  "
          f"(-{before - len(target)} уже-в-банке) -> к re-join: {len(target)}", flush=True)
    by_cls = collections.Counter(target.values())
    for c, n in by_cls.most_common():
        print(f"    {c:24s} {n}")

    # --sample: СТРАТИФИЦ. кап на класс — N равномерно по ВСЕМУ пулу класса.
    # НЕ первые N: пул упорядочен по репо/скрапу → первые N смещены (нерепрезентативны).
    # Равномерный шаг (stride) даёт честный срез: начало/четверти/конец пула.
    if args.sample:
        per_class = collections.defaultdict(list)
        for s, c in target.items():        # dict хранит порядок файла (py3.7+)
            per_class[c].append(s)
        kept = {}
        for c, shas in per_class.items():
            if len(shas) > args.sample:
                stride = len(shas) / args.sample
                pick = [shas[int(i * stride)] for i in range(args.sample)]
            else:
                pick = shas
            for s in pick:
                kept[s] = c
        target = kept
        print(f"[rejoin] --sample {args.sample}/класс СТРАТИФИЦ (равномерно по пулу) "
              f"-> к re-join: {len(target)}", flush=True)

    # 3) стримим пул, тянем код для нужных sha
    out = []
    found = set()
    scanned = 0
    for shard in sorted(glob.glob(args.pool)):
        for r in _iter(shard):
            scanned += 1
            s = r.get("content_sha256")
            if s in target and s not in found:
                code = r.get("content_redacted", "")
                if not code:
                    continue
                found.add(s)
                out.append({
                    "sha": s, "weak_class": target[s], "code": code[:MAXC],
                    "file_path": r.get("file_path", ""), "repo": r.get("repo", ""),
                    "language": r.get("language", ""),
                })
            if scanned % 500000 == 0:
                print(f"[rejoin] скан {scanned}  найдено {len(found)}/{len(target)}", flush=True)

    Path(args.out).write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in out) + ("\n" if out else ""),
        encoding="utf-8")
    miss = len(target) - len(found)
    print(f"\n[rejoin] СКАН {scanned}  re-join'нуто {len(found)}  "
          f"(не найдено в пуле {miss} — вычищены из пула/др. источник)")
    fby = collections.Counter(r["weak_class"] for r in out)
    for c, n in fby.most_common():
        print(f"    {c:24s} {n}")
    print(f"[out] {args.out}  → далее: consensus_route.py --candidates {args.out}")


if __name__ == "__main__":
    main()
