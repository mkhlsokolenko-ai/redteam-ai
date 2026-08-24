#!/usr/bin/env python3
"""ФИНАЛЬНЫЙ surface-корпус: все 4773 позитива + ГЕНУИННО-safe негативы (provenance-классик + Opus-genuine-safe + gen_apps-safe).
БЕЗ wild-шума в негативах (он давал ложную метрику FP). Правильный бенч мерит НАСТОЯЩИЙ FP.
Выход: surface_final_train/val.jsonl + data/bench/bench_proper.jsonl (held-out wild TP + held-out genuine-safe + curated 12).
"""
import json, sys, glob, collections, hashlib, re, math

sys.stdout.reconfigure(encoding="utf-8") if hasattr(sys.stdout, "reconfigure") else None
SYSTEM = ('Ты — детектор ПОВЕРХНОСТИ уязвимостей в vibe-coded коде. По фрагменту определи, какие '
          'классы уязвимой поверхности в нём присутствуют (не обязательно эксплуатируемые — это решит '
          'другой агент). Ответ строго JSON: {"classes": [<список class_id или пусто>]}.')
ALIAS = {"langchain-dangerous-exec-python": "a5_cmdi", "agent-unbounded-loop-python": None}


def H(c):
    return hashlib.sha1(re.sub(r"\s+", "", c or "").encode("utf-8", "ignore")).hexdigest()


def rec(code, classes):
    return {"messages": [{"role": "system", "content": SYSTEM},
                         {"role": "user", "content": code},
                         {"role": "assistant", "content": json.dumps({"classes": classes}, ensure_ascii=False)}],
            "meta": {"classes": classes}}


def cls_of(d):
    c = d.get("cls") or (d.get("classes") or [None])[0]
    return ALIAS.get(c, c)


def main():
    seen = set()
    # ИСКЛЮЧЕНИЕ большого held-out (755) — v3 обучается БЕЗ него (чистый лидерборд)
    import os as _os
    if _os.path.exists("data/bench/heldout_hashes.json"):
        for h in json.load(open("data/bench/heldout_hashes.json", encoding="utf-8")):
            seen.add(h)
        print(f"held-out исключено: {len(seen)} хешей")

    # wild-позитивы: held-out ~18% репо/класс → bench TP
    wild = collections.defaultdict(lambda: collections.defaultdict(list))
    for l in open("data/bench/wild_clean_real.jsonl", encoding="utf-8"):
        l = l.strip()
        if not l:
            continue
        d = json.loads(l)
        wild[d["cls"]][d.get("repo", "?")].append(d)
    wild_train, bench_tp = [], []
    for c, repos in wild.items():
        rl = sorted(repos.keys(), key=lambda x: str(x))
        nb = math.floor(len(rl) * 0.18)
        if sum(len(repos[r]) for r in rl) >= 4 and nb == 0:
            nb = 1
        br = set(rl[:nb])
        for r in rl:
            for row in repos[r]:
                (bench_tp if r in br else wild_train).append(row)
    for row in bench_tp:
        seen.add(H(row["code"]))  # bench TP не в train

    # ---- ПОЗИТИВЫ ----
    pos = []
    cls_cnt = collections.Counter()

    def add_pos(code, c):
        c = ALIAS.get(c, c)
        if not c or not code or len(code.strip()) < 15:
            return
        h = H(code)
        if h in seen:
            return
        seen.add(h)
        pos.append(rec(code, [c]))
        cls_cnt[c] += 1

    for row in wild_train:
        add_pos(row["code"], row["cls"])
    POS_FILES = (["data/train/train_positives.jsonl", "data/mutant/gold/_disambig_b7b8b2.jsonl",
                  "data/bench/blindzones_clean_real.jsonl",
                  "data/train/wild_moat_train.jsonl", "data/audit/train_clean_scrape.jsonl",
                  "data/audit/pilot_seeds.jsonl", "data/provenance/codeql_seeds.jsonl",
                  "data/provenance/semgrep_seeds.jsonl", "data/provenance/checkov_seeds.jsonl"]
                 + glob.glob("data/mutant/gold/*.jsonl") + glob.glob("data/audit/pilot_*.jsonl"))
    for f in POS_FILES:
        try:
            for l in open(f, encoding="utf-8"):
                l = l.strip()
                if not l:
                    continue
                d = json.loads(l)
                if d.get("label") == "neg" or d.get("classes") == []:
                    continue
                add_pos(d.get("code", ""), cls_of(d))
        except FileNotFoundError:
            pass

    # ---- НЕГАТИВЫ: provenance-классик-safe + Opus-genuine-safe + gen_apps-safe ----
    neg = []

    def add_neg(code):
        if not code or len(code.strip()) < 15:
            return False
        h = H(code)
        if h in seen:
            return False
        seen.add(h)
        neg.append(rec(code, []))
        return True

    # provenance neg (курировано-safe: параметриз.SQL/safe-cmd/path)
    nprov = 0
    for f in ["data/provenance/semgrep_seeds.jsonl", "data/provenance/checkov_seeds.jsonl"]:
        for l in open(f, encoding="utf-8"):
            try:
                d = json.loads(l)
            except Exception:
                continue
            if d.get("label") == "neg" and add_neg(d.get("code", "")):
                nprov += 1
    # gen_apps safe-варианты
    ngen_apps = 0
    try:
        gt = json.load(open("data/bench/_genapps_gt.json", encoding="utf-8"))
        for s in gt.get("neg", []):
            if add_neg(s["code"]):
                ngen_apps += 1
    except FileNotFoundError:
        pass
    # Opus genuine-safe (verify-confirmed, unescaped): held-out ~40 → bench, rest → train
    gsafe = json.load(open("data/bench/_safe_negs_r1.json", encoding="utf-8"))
    bench_safe = []
    for i, s in enumerate(gsafe):
        code = s["code"]
        h = H(code)
        if h in seen:
            continue
        if len(bench_safe) < 40 and i % 5 == 0:   # каждый 5-й (до 40) → held-out bench
            seen.add(h)
            bench_safe.append(rec(code, []))
        else:
            add_neg(code)
    nopus = len(neg) - nprov - ngen_apps

    # curated 12 (6 TP + 6 safe) → в bench
    cur_tp, cur_safe = [], []
    try:
        for d in json.load(open("data/bench/_test12.json", encoding="utf-8")):
            if d["t"] == "TP":
                cur_tp.append(rec(d["code"], [d["cls"]]))
            else:
                cur_safe.append(rec(d["code"], []))
    except FileNotFoundError:
        pass

    # ---- стратиф. сплит 92/8 ----
    bycls = collections.defaultdict(list)
    for r in pos:
        bycls[r["meta"]["classes"][0]].append(r)
    bycls["__neg__"] = neg
    train, val = [], []
    for c, rows in bycls.items():
        k = max(1, round(len(rows) * 0.08))
        val += rows[:k]
        train += rows[k:]

    # ---- правильный бенч ----
    bench = ([rec(r["code"], [r["cls"]]) for r in bench_tp] + cur_tp
             + bench_safe + cur_safe)
    n_btp = len(bench_tp) + len(cur_tp)
    n_bsafe = len(bench_safe) + len(cur_safe)

    with open("data/training/surface_v3final_train.jsonl", "w", encoding="utf-8") as f:
        for r in train:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    with open("data/training/surface_v3final_val.jsonl", "w", encoding="utf-8") as f:
        for r in val:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    with open("data/bench/bench_proper.jsonl", "w", encoding="utf-8") as f:
        for r in bench:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    print(f"ПОЗИТИВЫ {len(pos)} | НЕГАТИВЫ {len(neg)} (prov {nprov} + genapps {ngen_apps} + opus-safe {nopus}) | neg-доля {100*len(neg)//(len(pos)+len(neg))}%")
    print(f"TRAIN {len(train)} | VAL {len(val)}")
    print(f"BENCH_PROPER {len(bench)}: {n_btp} genuine-TP + {n_bsafe} genuine-safe (held-out, мерит настоящий FP)")


if __name__ == "__main__":
    main()
