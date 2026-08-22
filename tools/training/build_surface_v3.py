#!/usr/bin/env python3
"""v3 surface-корпус: base(train_balanced) + wild_clean_real (repo-дизъюнктный сплит train/bench) + d5-мутанты.
Выход: data/training/surface_v3_train.jsonl + surface_v3_val.jsonl (SFT) + data/bench/wild_bench_v4.jsonl (held-out, repo-дизъюнкт с train).
Запуск: python tools/training/build_surface_v3.py
"""
import json, sys, glob, collections, hashlib, math

sys.stdout.reconfigure(encoding="utf-8") if hasattr(sys.stdout, "reconfigure") else None
SYSTEM = ('Ты — детектор ПОВЕРХНОСТИ уязвимостей в vibe-coded коде. По фрагменту определи, какие '
          'классы уязвимой поверхности в нём присутствуют (не обязательно эксплуатируемые — это решит '
          'другой агент). Ответ строго JSON: {"classes": [<список class_id или пусто>]}.')
ALIAS = {"langchain-dangerous-exec-python": "a5_cmdi", "agent-unbounded-loop-python": None}
BENCH_FRAC = 0.20  # доля репо/класс в held-out wild-bench (repo-дизъюнкт)


def h(code):
    return hashlib.sha1((code or "").strip().encode("utf-8", "ignore")).hexdigest()


def rec(code, classes):
    return {"messages": [{"role": "system", "content": SYSTEM},
                         {"role": "user", "content": code},
                         {"role": "assistant", "content": json.dumps({"classes": classes}, ensure_ascii=False)}],
            "meta": {"classes": classes}}


def main():
    # 1) wild: repo-дизъюнктный сплит train/bench по классу
    wild = collections.defaultdict(lambda: collections.defaultdict(list))  # cls -> repo -> [rows]
    for l in open("data/bench/wild_clean_real.jsonl", encoding="utf-8"):
        l = l.strip()
        if not l:
            continue
        d = json.loads(l)
        wild[d["cls"]][d.get("repo", "?")].append(d)
    wild_train, wild_bench = [], []
    split_report = {}
    for cls, repos in wild.items():
        rlist = sorted(repos.keys())  # детерминированно
        n_ex = sum(len(repos[r]) for r in rlist)
        n_bench_repos = math.floor(len(rlist) * BENCH_FRAC)
        if n_ex >= 3 and n_bench_repos == 0:
            n_bench_repos = 1  # мин. представимость bench для не-крошечных классов
        bench_repos = set(rlist[:n_bench_repos])  # первые N репо → bench
        b = t = 0
        for r in rlist:
            for row in repos[r]:
                (wild_bench if r in bench_repos else wild_train).append(row)
                if r in bench_repos:
                    b += 1
                else:
                    t += 1
        split_report[cls] = (t, b)

    # 2) позитивы v3 = train_balanced + wild_train + d5-gold-мутанты (dedup по коду)
    seen = set()
    pos = []
    cls_cnt = collections.Counter()

    def add_pos(code, cls):
        cls = ALIAS.get(cls, cls)
        if cls is None:
            return
        k = h(code)
        if k in seen or len(code.strip()) < 15:
            return
        seen.add(k)
        pos.append(rec(code, [cls]))
        cls_cnt[cls] += 1

    for l in open("data/train/train_balanced.jsonl", encoding="utf-8"):
        l = l.strip()
        if not l:
            continue
        d = json.loads(l)
        add_pos(d["code"], d["cls"])
    for row in wild_train:
        add_pos(row["code"], row["cls"])
    for l in open("data/mutant/gold/d5_sysprompt_leak.jsonl", encoding="utf-8"):
        l = l.strip()
        if not l:
            continue
        add_pos(json.loads(l)["code"], "d5_sysprompt_leak")

    # 3) негативы = provenance neg (dedup, не пересекать с bench-репо не нужно — они синтетич.)
    neg = []
    for f in glob.glob("data/provenance/*_seeds.jsonl"):
        for l in open(f, encoding="utf-8"):
            try:
                d = json.loads(l)
            except Exception:
                continue
            if d.get("label") != "neg":
                continue
            k = h(d["code"])
            if k in seen or len(d["code"].strip()) < 20:
                continue
            seen.add(k)
            neg.append(rec(d["code"], []))

    # 4) стратиф. сплит 92/8
    bycls = collections.defaultdict(list)
    for r in pos:
        bycls[r["meta"]["classes"][0]].append(r)
    bycls["__neg__"] = neg
    train, val = [], []
    for cls, rows in bycls.items():
        k = max(1, round(len(rows) * 0.08))
        val += rows[:k]
        train += rows[k:]

    # 5) wild-bench в surface-формате (held-out, repo-дизъюнкт с train)
    bench = [rec(r["code"], [r["cls"]]) for r in wild_bench]

    with open("data/training/surface_v3_train.jsonl", "w", encoding="utf-8") as f:
        for r in train:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    with open("data/training/surface_v3_val.jsonl", "w", encoding="utf-8") as f:
        for r in val:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    with open("data/bench/wild_bench_v4.jsonl", "w", encoding="utf-8") as f:
        for r in bench:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    print(f"POS {len(pos)} (из них wild-train {sum(1 for _ in wild_train)}) | NEG {len(neg)} | "
          f"TRAIN {len(train)} | VAL {len(val)} | WILD-BENCH {len(bench)}")
    print("wild split (train/bench) по классам:")
    for cls, (t, b) in sorted(split_report.items(), key=lambda x: -x[1][0]):
        print(f"  {cls}: train {t} / bench {b}")
    print("топ-классы в позитивах:", dict(cls_cnt.most_common(8)))


if __name__ == "__main__":
    main()
