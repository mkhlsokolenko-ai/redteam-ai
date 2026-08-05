#!/usr/bin/env python3
"""
Red Team AI — слепой 17-классовый бенч НОВОГО Экзекьютера (few-shot + self-consistency) на held-out.

Для каждого примера кандидат-класс = weak_class (или первый gold), gold = (кандидат ∈ classes).
POST (code, кандидат) → /executor → exploitable. Скор per-class + СПЛИТ AI-native (moat) / классика
(не покрыта, CodeQL-pending) — иначе агрегат вводит в заблуждение.

Запуск: python executor_heldout_bench.py --heldout data/bench/heldout_ALL.bench.jsonl \
          --executor-url http://127.0.0.1:8904 --out data/bench/newpipe_heldout.json
"""
from __future__ import annotations
import argparse, json, io, sys, urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

# AI-native moat (LLM-специфика) — наша сила. Остальное = классика (taint, CodeQL закроет).
AINATIVE = {"b5_prompt_injection", "b7_agent_tools", "b8_sandbox_escape", "c1_embed_egress",
            "c2_vector_egress", "d3_rag_ingest", "d4_insecure_output", "d5_sysprompt_leak"}


def judge(url, cls, code, timeout=400):
    body = json.dumps({"class": cls, "code": code[:11000]}).encode()
    req = urllib.request.Request(url.rstrip("/") + "/executor", data=body,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return bool(json.loads(r.read()).get("exploitable"))
    except Exception:
        return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--heldout", default="data/bench/heldout_ALL.bench.jsonl")
    ap.add_argument("--executor-url", default="http://127.0.0.1:8904")
    ap.add_argument("--workers", type=int, default=1)
    ap.add_argument("--out", default="data/bench/newpipe_heldout.json")
    a = ap.parse_args()

    rows = []
    for line in io.open(a.heldout, encoding="utf-8"):
        line = line.strip()
        if not line:
            continue
        r = json.loads(line)
        classes = r.get("classes") or []
        cand = r.get("weak_class") or (classes[0] if classes else None)
        if not cand:
            continue
        rows.append({"code": r.get("code", ""), "cand": cand, "gold": cand in classes})
    print(f"примеров с кандидат-классом: {len(rows)} | pos={sum(x['gold'] for x in rows)} "
          f"neg={sum(not x['gold'] for x in rows)}", file=sys.stderr)

    # судим
    preds = [None] * len(rows)
    with ThreadPoolExecutor(max_workers=a.workers) as ex:
        futs = {ex.submit(judge, a.executor_url, rows[i]["cand"], rows[i]["code"]): i for i in range(len(rows))}
        for fut in as_completed(futs):
            preds[futs[fut]] = fut.result()

    # per-class
    from collections import defaultdict
    pc = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "err": 0})
    for x, p in zip(rows, preds):
        c = pc[x["cand"]]
        if p is None:
            c["err"] += 1
            continue
        if x["gold"] and p:
            c["tp"] += 1
        elif x["gold"] and not p:
            c["fn"] += 1
        elif not x["gold"] and p:
            c["fp"] += 1
        else:
            c["tn"] += 1

    def prf(d):
        P = d["tp"] / (d["tp"] + d["fp"]) if d["tp"] + d["fp"] else 0.0
        R = d["tp"] / (d["tp"] + d["fn"]) if d["tp"] + d["fn"] else 0.0
        F = 2 * P * R / (P + R) if P + R else 0.0
        return P, R, F

    print(f"\n{'КЛАСС':22} {'grp':4} tp fp fn tn  P    R    F1")
    macro = {"ainative": [], "classic": []}
    out_pc = {}
    for cls in sorted(pc):
        d = pc[cls]
        P, R, F = prf(d)
        grp = "AI" if cls in AINATIVE else "cls"
        macro["ainative" if cls in AINATIVE else "classic"].append((P, R, F))
        out_pc[cls] = {**d, "P": round(P, 3), "R": round(R, 3), "F1": round(F, 3), "group": grp}
        print(f"{cls:22} {grp:4} {d['tp']:2} {d['fp']:2} {d['fn']:2} {d['tn']:2}  {P:.2f} {R:.2f} {F:.2f}")

    def macro_of(lst):
        if not lst:
            return (0.0, 0.0, 0.0)
        return tuple(sum(x[i] for x in lst) / len(lst) for i in range(3))

    ai = macro_of(macro["ainative"]); cl = macro_of(macro["classic"])
    allm = macro_of(macro["ainative"] + macro["classic"])
    print(f"\n=== MACRO ===")
    print(f"  AI-native moat ({len(macro['ainative'])} кл): P={ai[0]:.2f} R={ai[1]:.2f} F1={ai[2]:.2f}")
    print(f"  Классика     ({len(macro['classic'])} кл): P={cl[0]:.2f} R={cl[1]:.2f} F1={cl[2]:.2f}  (CodeQL-pending)")
    print(f"  ВСЕ 17       : P={allm[0]:.2f} R={allm[1]:.2f} F1={allm[2]:.2f}")

    json.dump({"per_class": out_pc,
               "macro_ainative": {"P": ai[0], "R": ai[1], "F1": ai[2], "n": len(macro["ainative"])},
               "macro_classic": {"P": cl[0], "R": cl[1], "F1": cl[2], "n": len(macro["classic"])},
               "macro_all": {"P": allm[0], "R": allm[1], "F1": allm[2]}},
              io.open(a.out, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print(f"→ {a.out}")


if __name__ == "__main__":
    main()
