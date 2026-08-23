#!/usr/bin/env python3
"""ПОЛНЫЙ surface-корпус С НУЛЯ: ВСЕ позитивы со всех итераций (dedup) + сбалансированный негатив-набор.
Без доливов/переливов/капов — просто всё чистое, что есть, + негативы под баланс.
Позитивы: train_positives(prov+scrape+mutant) + wild_clean_real + все mutant/gold + blindzones + pilots + scrape-clean + provenance-pos.
Негативы: provenance-neg (классик-safe: параметриз.SQL/safe-cmd/path) + wild-негативы (border + candidate-сэмпл, repo-дизъюнкт).
Выход: surface_full_train/val.jsonl + data/bench/wild_bench_full.jsonl (pos+neg, repo-дизъюнкт, мерит FP).
"""
import json, sys, glob, collections, hashlib, re, math

sys.stdout.reconfigure(encoding="utf-8") if hasattr(sys.stdout, "reconfigure") else None
SYSTEM = ('Ты — детектор ПОВЕРХНОСТИ уязвимостей в vibe-coded коде. По фрагменту определи, какие '
          'классы уязвимой поверхности в нём присутствуют (не обязательно эксплуатируемые — это решит '
          'другой агент). Ответ строго JSON: {"classes": [<список class_id или пусто>]}.')
ALIAS = {"langchain-dangerous-exec-python": "a5_cmdi", "agent-unbounded-loop-python": None}
BENCH_POS_FRAC = 0.15   # доля репо/класс wild-позитивов в held-out
NEG_BENCH = 120         # wild-негативов в held-out (repo-дизъюнкт с train)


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

    # ---- ПОЗИТИВЫ: все источники, dedup. wild_clean_real держим отдельно (repo-дизъюнктный сплит) ----
    # wild-позитивы с repo для held-out
    wild = collections.defaultdict(lambda: collections.defaultdict(list))
    for l in open("data/bench/wild_clean_real.jsonl", encoding="utf-8"):
        l = l.strip()
        if not l:
            continue
        d = json.loads(l)
        wild[d["cls"]][d.get("repo", "?")].append(d)
    wild_train_pos, wild_bench_pos = [], []
    for c, repos in wild.items():
        rl = sorted(repos.keys(), key=lambda x: str(x))
        nb = math.floor(len(rl) * BENCH_POS_FRAC)
        if sum(len(repos[r]) for r in rl) >= 4 and nb == 0:
            nb = 1
        br = set(rl[:nb])
        for r in rl:
            for row in repos[r]:
                (wild_bench_pos if r in br else wild_train_pos).append(row)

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

    # wild-train позитивы (held-out репо уже отложены в seen ниже, чтобы не утекли в train)
    for row in wild_bench_pos:
        seen.add(H(row["code"]))          # bench-позитивы НЕ в train
    for row in wild_train_pos:
        add_pos(row["code"], row["cls"])
    # все остальные позитив-файлы
    POS_FILES = (["data/train/train_positives.jsonl", "data/bench/blindzones_clean_real.jsonl",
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

    # ---- НЕГАТИВЫ: provenance-neg (классик-safe) + wild-негативы ----
    neg_train, neg_bench = [], []
    for f in ["data/provenance/semgrep_seeds.jsonl", "data/provenance/checkov_seeds.jsonl"]:
        for l in open(f, encoding="utf-8"):
            try:
                d = json.loads(l)
            except Exception:
                continue
            if d.get("label") != "neg":
                continue
            code = d.get("code", "")
            if len(code.strip()) < 20:
                continue
            h = H(code)
            if h in seen:
                continue
            seen.add(h)
            neg_train.append(rec(code, []))
    nprov = len(neg_train)

    # wild-негативы: border + candidate-сэмпл (repo-дизъюнкт от позитивов), кап 2/репо
    pos_repo = set()
    for l in open("data/bench/wild_clean_real.jsonl", encoding="utf-8"):
        l = l.strip()
        if l:
            pos_repo.add(json.loads(l).get("repo"))
    wneg_by_repo = collections.defaultdict(list)
    per_repo = collections.Counter()
    # border-файлы
    for f in ["data/bench/wild_clean_border.jsonl", "data/audit/border_scrape.jsonl"]:
        try:
            for l in open(f, encoding="utf-8"):
                l = l.strip()
                if not l:
                    continue
                d = json.loads(l)
                code = d.get("code", "")
                repo = d.get("repo", "?")
                if repo in pos_repo or len(code) < 20:
                    continue
                h = H(code)
                if h in seen:
                    continue
                seen.add(h)
                wneg_by_repo[repo].append(rec(code, []))
        except FileNotFoundError:
            pass
    # candidate-сэмпл до нужного объёма (баланс ~= 0.8x позитивов)
    target_neg = int(len(pos) * 0.8)
    for l in open("data/bench/wild_moat_candidates.jsonl", encoding="utf-8"):
        cur = nprov + sum(len(v) for v in wneg_by_repo.values())
        if cur >= target_neg:
            break
        l = l.strip()
        if not l:
            continue
        try:
            d = json.loads(l)
        except Exception:
            continue
        repo = d.get("repo", "?")
        code = d.get("code", "")
        if repo in pos_repo or len(code) < 25 or per_repo[repo] >= 2:
            continue
        h = H(code)
        if h in seen:
            continue
        seen.add(h)
        per_repo[repo] += 1
        wneg_by_repo[repo].append(rec(code[:2500], []))
    # repo-дизъюнктный сплит wild-негативов: первые NEG_BENCH → bench
    repos_sorted = sorted(wneg_by_repo.keys(), key=lambda x: str(x))
    cnt = 0
    for r in repos_sorted:
        if cnt < NEG_BENCH:
            neg_bench += wneg_by_repo[r]
            cnt += len(wneg_by_repo[r])
        else:
            neg_train += wneg_by_repo[r]
    nwild = len(neg_train) - nprov

    # ---- стратиф. сплит 92/8 ----
    bycls = collections.defaultdict(list)
    for r in pos:
        bycls[r["meta"]["classes"][0]].append(r)
    bycls["__neg__"] = neg_train
    train, val = [], []
    for c, rows in bycls.items():
        k = max(1, round(len(rows) * 0.08))
        val += rows[:k]
        train += rows[k:]

    bench = [rec(r["code"], [r["cls"]]) for r in wild_bench_pos] + neg_bench

    with open("data/training/surface_full_train.jsonl", "w", encoding="utf-8") as f:
        for r in train:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    with open("data/training/surface_full_val.jsonl", "w", encoding="utf-8") as f:
        for r in val:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    with open("data/bench/wild_bench_full.jsonl", "w", encoding="utf-8") as f:
        for r in bench:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    npos, nneg = len(pos), len(neg_train)
    print(f"ПОЗИТИВЫ {npos} (уник, все источники) | НЕГАТИВЫ {nneg} (prov-классик {nprov} + wild {nwild}) | neg-доля {100*nneg//(npos+nneg)}%")
    print(f"TRAIN {len(train)} | VAL {len(val)} | WILD-BENCH {len(bench)} ({len(wild_bench_pos)} pos + {len(neg_bench)} neg)")
    print("топ-классы позитивов:", dict(cls_cnt.most_common(6)))


if __name__ == "__main__":
    main()
