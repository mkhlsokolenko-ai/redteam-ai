#!/usr/bin/env python3
"""БОЛЬШОЙ чистый held-out взамен шумного 226: провенанс ground-truth (pos+neg, кап/класс) +
genuine-safe + wild/мутант moat. Дизъюнктен с ТРЕНИРОВКОЙ (хеши в heldout_hashes.json → v3-builder исключит).
Выход: data/bench/big_heldout.jsonl (id/code/classes/label/group) + data/bench/heldout_hashes.json.
Детерминированно (сортировка+слайс, без random).
"""
import json, glob, collections, hashlib, re, math

def H(c):
    return hashlib.sha1(re.sub(r"\s+", "", c or "").encode("utf-8", "ignore")).hexdigest()

AI = {"b5_prompt_injection","b5b_cot_forgery","b7_agent_tools","b8_sandbox_escape","c1_embed_egress",
      "c2_vector_egress","d3_rag_ingest","d4_insecure_output","d5_sysprompt_leak","openai-missing-moderation","c5_public_share"}
ALIAS = {"langchain-dangerous-exec-python": "a5_cmdi", "agent-unbounded-loop-python": None}
CLASSIC_CAP = 70     # макс pos/класс из провенанса в held-out (баланс, не давить a5/a3)
NEG_CLASSIC_CAP = 60 # макс neg/класс


def main():
    heldout = []          # {code, classes}
    hashes = set()
    seen = set()

    def add(code, classes):
        code = (code or "").strip()
        if len(code) < 15:
            return False
        h = H(code)
        if h in seen:
            return False
        seen.add(h); hashes.add(h)
        heldout.append({"code": code[:2500], "classes": classes})
        return True

    # ---- провенанс: pos + neg, детерминированный слайс, кап/класс ----
    prov = collections.defaultdict(lambda: {"pos": [], "neg": []})
    for f in ["data/provenance/codeql_seeds.jsonl", "data/provenance/semgrep_seeds.jsonl", "data/provenance/checkov_seeds.jsonl"]:
        for l in open(f, encoding="utf-8"):
            l = l.strip()
            if not l:
                continue
            try: d = json.loads(l)
            except: continue
            c = ALIAS.get(d.get("cls"), d.get("cls"))
            if not c: continue
            prov[c]["neg" if d.get("label") == "neg" else "pos"].append(d.get("code", ""))
    nprov_pos = nprov_neg = 0
    for c, dd in prov.items():
        # детерминированно: сортируем по хешу кода → берём каждый ~5-й (20%) до капа
        for kind, cap, isneg in (("pos", CLASSIC_CAP, False), ("neg", NEG_CLASSIC_CAP, True)):
            codes = sorted(set(dd[kind]), key=lambda x: H(x))
            take = codes[::5][:cap]   # каждый 5-й (20% held-out), кап
            for code in take:
                if add(code, [] if isneg else [c]):
                    if isneg: nprov_neg += 1
                    else: nprov_pos += 1

    # ---- genuine-safe: ~40% (детерминированно каждый 2-3-й) ----
    gs = json.load(open("data/bench/_safe_negs_r1.json", encoding="utf-8"))
    ngs = 0
    for i, s in enumerate(sorted(gs, key=lambda x: H(x["code"]))):
        if i % 2 == 0:  # ~половина в held-out
            if add(s["code"], []): ngs += 1

    # ---- wild moat: ~20% репо/класс (repo-дизъюнкт), детерминированно ----
    wild = collections.defaultdict(lambda: collections.defaultdict(list))
    for l in open("data/bench/wild_clean_real.jsonl", encoding="utf-8"):
        l = l.strip()
        if not l: continue
        d = json.loads(l); wild[d["cls"]][d.get("repo", "?")].append(d)
    nwild = 0
    for c, repos in wild.items():
        rl = sorted(repos.keys(), key=lambda x: str(x))
        nb = max(1, math.floor(len(rl) * 0.20))
        for r in rl[:nb]:
            for row in repos[r]:
                if add(row["code"], [c]): nwild += 1

    # ---- мутант d5/b8 (wild-тонкие): ~10 каждого ----
    nmut = 0
    for c in ("d5_sysprompt_leak", "b8_sandbox_escape"):
        p = f"data/mutant/gold/{c}.jsonl"
        try:
            rows = [json.loads(l) for l in open(p, encoding="utf-8") if l.strip()]
            for d in sorted(rows, key=lambda x: H(x["code"]))[::4][:10]:
                if add(d["code"], [c]): nmut += 1
        except FileNotFoundError:
            pass

    # ---- запись ----
    out = []
    for i, r in enumerate(heldout, 1):
        cls = r["classes"]
        grp = "negative" if not cls else ("ai_native" if cls[0] in AI else "classic")
        out.append({"id": f"bh-{i:04d}", "code": r["code"], "classes": cls, "label": 1 if cls else 0, "group": grp})
    with open("data/bench/big_heldout.jsonl", "w", encoding="utf-8") as f:
        for r in out:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    json.dump(sorted(hashes), open("data/bench/heldout_hashes.json", "w", encoding="utf-8"))

    g = collections.Counter(r["group"] for r in out)
    print(f"BIG HELD-OUT {len(out)}: provenance {nprov_pos}pos/{nprov_neg}neg + genuine-safe {ngs} + wild {nwild} + мутант {nmut}")
    print(f"группы: {dict(g)} | хешей-исключения для v3: {len(hashes)}")


if __name__ == "__main__":
    main()
