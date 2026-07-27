#!/usr/bin/env python3
"""
Red Team AI — снапшот прогресса фарма: наполнение классов (дедуп CONFIRMED) + скрапинг-пул.

Считает по обеим линиям суда (A=32B, B=deepseek) число НЕЗАВИСИМО подтверждённых
(verifier_verdict==CONFIRMED) находок, дедуплицированных по (repo, file_path), на класс —
это единственная честная метрика к floor≥40 для QLoRA-корпуса Стратега-32B (см. docs/FINETUNE.md).
Плюс размер сырого пула и число репо-кандидатов (скрапинг).

Запуск: PYTHONUTF8=1 py tools/cascade/farm_stats.py
"""
import json, glob, os, sys
from collections import defaultdict, Counter

FLOOR = 40
LABELS = ["data/labeled/recall_pool_labels.jsonl",
          "data/labeled/recall_pool_labels_deepseek.jsonl"]


def main():
    conf = defaultdict(set)
    verd = defaultdict(Counter)
    lane_v = defaultdict(Counter)
    for lf in LABELS:
        lane = "B(deepseek)" if "deepseek" in lf else "A(32B)"
        if not os.path.exists(lf):
            continue
        for line in open(lf, encoding="utf-8"):
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
            except Exception:
                continue
            c = r.get("class", "?")
            v = r.get("verifier_verdict") or "(no-verify)"
            verd[c][v] += 1
            lane_v[lane][v] += 1
            if v == "CONFIRMED":
                conf[c].add((r.get("repo"), r.get("file_path")))

    print("=== НАПОЛНЕНИЕ КЛАССОВ (дедуп CONFIRMED по repo+file, обе линии) ===")
    print(f"{'класс':24}{'CONF':>5}{'до floor':>9}   verif C/R/(не дошло)")
    allc = set(conf) | set(verd)
    for c in sorted(allc, key=lambda c: -len(conf.get(c, ()))):
        n = len(conf.get(c, ()))
        d = verd[c]
        C = d.get("CONFIRMED", 0)
        R = d.get("REFUTED", 0)
        rest = sum(v for k, v in d.items() if k not in ("CONFIRMED", "REFUTED"))
        tag = "OK" if n >= FLOOR else f"+{FLOOR - n}"
        print(f"{c:24}{n:>5}{tag:>9}   {C}/{R}/{rest}")
    tot = sum(len(s) for s in conf.values())
    met = sum(1 for c in conf if len(conf[c]) >= FLOOR)
    print(f"\nВСЕГО дедуп-CONFIRMED: {tot} | классов ≥{FLOOR}: {met}/12")
    for lane, d in lane_v.items():
        reached = d.get("CONFIRMED", 0) + d.get("REFUTED", 0)
        print(f"  Линия {lane}: CONF={d.get('CONFIRMED',0)} REFU={d.get('REFUTED',0)} "
              f"дошло-до-верифа={reached} всего-меток={sum(d.values())}")

    print("\n=== СКРАПИНГ / ПУЛ ===")
    pool = sorted(glob.glob("data/scraped/files*.jsonl"))
    tot_files = 0
    for p in pool:
        n = sum(1 for _ in open(p, encoding="utf-8", errors="ignore"))
        tot_files += n
    print(f"  файлов в сыром пуле: {tot_files} ({len(pool)} шардов)")
    cands = sorted(glob.glob("data/candidates/candidates*scored.csv"))
    tot_repos = 0
    for c in cands:
        n = max(0, sum(1 for _ in open(c, encoding="utf-8", errors="ignore")) - 1)
        tot_repos += n
    print(f"  репо-кандидатов (скоринг): {tot_repos} ({len(cands)} CSV)")
    # свежие шарды (по времени модификации) — что докидывает текущий скрап
    fresh = sorted(pool, key=lambda p: os.path.getmtime(p), reverse=True)[:3]
    if fresh:
        print("  свежайшие шарды:", ", ".join(os.path.basename(f) for f in fresh))


if __name__ == "__main__":
    sys.exit(main())
