#!/usr/bin/env python3
"""v3.1 surface: v3-позитивы + БАЛАНС негативами (provenance + wild-негативы border/candidates).
Фикс FP-регрессии v3 (87% FP на безопасном коде): модель учится выдавать [] на реалистичный safe-код.
Выход: surface_v31_train/val.jsonl + data/bench/wild_bench_v5.jsonl (позитивы + repo-дизъюнктные негативы → мерит FP).
Запуск: python tools/training/build_surface_v31.py
"""
import json, sys, glob, collections, hashlib, math

sys.stdout.reconfigure(encoding="utf-8") if hasattr(sys.stdout, "reconfigure") else None
SYSTEM = ('Ты — детектор ПОВЕРХНОСТИ уязвимостей в vibe-coded коде. По фрагменту определи, какие '
          'классы уязвимой поверхности в нём присутствуют (не обязательно эксплуатируемые — это решит '
          'другой агент). Ответ строго JSON: {"classes": [<список class_id или пусто>]}.')
ALIAS = {"langchain-dangerous-exec-python": "a5_cmdi", "agent-unbounded-loop-python": None}
BENCH_FRAC = 0.20
NEG_BENCH = 45   # сколько wild-негативов в held-out bench (repo-дизъюнкт с train)


def h(code):
    return hashlib.sha1((code or "").strip().encode("utf-8", "ignore")).hexdigest()


def rec(code, classes):
    return {"messages": [{"role": "system", "content": SYSTEM},
                         {"role": "user", "content": code},
                         {"role": "assistant", "content": json.dumps({"classes": classes}, ensure_ascii=False)}],
            "meta": {"classes": classes}}


def main():
    # 1) wild-позитивы: repo-дизъюнктный сплит (как v3)
    wild = collections.defaultdict(lambda: collections.defaultdict(list))
    for l in open("data/bench/wild_clean_real.jsonl", encoding="utf-8"):
        l = l.strip()
        if not l:
            continue
        d = json.loads(l)
        wild[d["cls"]][d.get("repo", "?")].append(d)
    wild_train, wild_bench_pos = [], []
    for cls, repos in wild.items():
        rlist = sorted(repos.keys())
        nb = math.floor(len(rlist) * BENCH_FRAC)
        if sum(len(repos[r]) for r in rlist) >= 3 and nb == 0:
            nb = 1
        bench_repos = set(rlist[:nb])
        for r in rlist:
            for row in repos[r]:
                (wild_bench_pos if r in bench_repos else wild_train).append(row)

    # 2) позитивы = train_balanced + wild_train + d5-мутанты (dedup)
    seen = set()
    pos = []

    def add_pos(code, cls):
        cls = ALIAS.get(cls, cls)
        if cls is None or len(code.strip()) < 15:
            return
        k = h(code)
        if k in seen:
            return
        seen.add(k)
        pos.append(rec(code, [cls]))

    for l in open("data/train/train_balanced.jsonl", encoding="utf-8"):
        l = l.strip()
        if l:
            d = json.loads(l)
            add_pos(d["code"], d["cls"])
    for row in wild_train:
        add_pos(row["code"], row["cls"])
    for l in open("data/mutant/gold/d5_sysprompt_leak.jsonl", encoding="utf-8"):
        l = l.strip()
        if l:
            add_pos(json.loads(l)["code"], "d5_sysprompt_leak")

    # 3) НЕГАТИВЫ: provenance + wild-негативы (repo-дизъюнктный сплит train/bench)
    neg_train, neg_bench = [], []
    # provenance negs → train
    for f in glob.glob("data/provenance/*_seeds.jsonl"):
        for l in open(f, encoding="utf-8"):
            try:
                d = json.loads(l)
            except Exception:
                continue
            if d.get("label") != "neg" or len(d["code"].strip()) < 20:
                continue
            k = h(d["code"])
            if k in seen:
                continue
            seen.add(k)
            neg_train.append(rec(d["code"], []))
    nprov = len(neg_train)
    # wild-негативы: repo-дизъюнктный сплит (первые NEG_BENCH уник-репо → bench)
    wneg = json.load(open("data/bench/_wild_negs_pool.json", encoding="utf-8"))
    by_repo = collections.defaultdict(list)
    for n in wneg:
        by_repo[n.get("repo", "?")].append(n)
    repos_sorted = sorted(by_repo.keys(), key=lambda x: str(x))
    bench_neg_repos, cnt = set(), 0
    for r in repos_sorted:
        if cnt >= NEG_BENCH:
            break
        bench_neg_repos.add(r)
        cnt += len(by_repo[r])
    for r in repos_sorted:
        for n in by_repo[r]:
            k = h(n["code"])
            if k in seen:
                continue
            seen.add(k)
            (neg_bench if r in bench_neg_repos else neg_train).append(rec(n["code"], []))
    nwild_neg = len(neg_train) - nprov

    # 4) стратиф. сплит 92/8
    bycls = collections.defaultdict(list)
    for r in pos:
        bycls[r["meta"]["classes"][0]].append(r)
    bycls["__neg__"] = neg_train
    train, val = [], []
    for cls, rows in bycls.items():
        k = max(1, round(len(rows) * 0.08))
        val += rows[:k]
        train += rows[k:]

    # 5) wild-bench v5 = позитивы (bench split) + негативы (bench split)
    bench = [rec(r["code"], [r["cls"]]) for r in wild_bench_pos] + neg_bench

    with open("data/training/surface_v31_train.jsonl", "w", encoding="utf-8") as f:
        for r in train:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    with open("data/training/surface_v31_val.jsonl", "w", encoding="utf-8") as f:
        for r in val:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    with open("data/bench/wild_bench_v5.jsonl", "w", encoding="utf-8") as f:
        for r in bench:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    npos, nneg = len(pos), len(neg_train)
    print(f"POS {npos} | NEG {nneg} (prov {nprov} + wild {nwild_neg}) | neg-доля {100*nneg//(npos+nneg)}%")
    print(f"TRAIN {len(train)} | VAL {len(val)} | WILD-BENCH-v5 {len(bench)} ({len(wild_bench_pos)} pos + {len(neg_bench)} neg)")


if __name__ == "__main__":
    main()
