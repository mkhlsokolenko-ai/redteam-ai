#!/usr/bin/env python3
"""Слепой замер ПОЛНОГО ПРОДУКТА на реальных harvest-репо: full_gate (Semgrep+CodeQL+supply+
isolation) → Экзекьютер. Без ground-truth. Меряет по гейтам/классам/репо: candidates (что поймала
поверхность) → confirmed (что Экзекьютер подтвердил как эксплуатируемое) + примеры цепочек.
Запуск на боксе: cd /root/RedTeam && .venv/bin/python tools/bench/blind_scan.py"""
import collections
import json
import os
import sys

import httpx

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "worker"))
import full_gate as fg    # noqa: E402

REPOS_DIR = os.environ.get("REPOS_DIR", "/root/harvest_repos")
EXEC = os.environ.get("EXECUTOR_URL", "http://127.0.0.1:8904") + "/executor"
OUT = os.environ.get("OUT", "/root/blind_scan_result.json")


def judge(cls, code):
    try:
        r = httpx.post(EXEC, json={"class": cls, "code": (code or "")[:4000]}, timeout=120)
        return r.json()
    except Exception as e:
        return {"exploitable": False, "chain": f"err:{e}"}


def main():
    agg = {"repos": {}, "per_class": collections.defaultdict(lambda: {"cand": 0, "conf": 0}),
           "per_gate": collections.defaultdict(lambda: {"cand": 0, "conf": 0}),
           "cand": 0, "conf": 0, "examples": []}
    for repo in sorted(os.listdir(REPOS_DIR)):
        path = os.path.join(REPOS_DIR, repo)
        if not os.path.isdir(path):
            continue
        try:
            cands = fg.full_gate(path)
        except Exception as e:
            print(f"{repo}: full_gate FAIL {e}", flush=True)
            continue
        rc = rf = 0
        for c in cands:
            cls, gate = c["cls"], c.get("gate", "?")
            v = judge(cls, c.get("code", ""))
            agg["cand"] += 1
            rc += 1
            agg["per_class"][cls]["cand"] += 1
            agg["per_gate"][gate]["cand"] += 1
            if v.get("exploitable"):
                agg["conf"] += 1
                rf += 1
                agg["per_class"][cls]["conf"] += 1
                agg["per_gate"][gate]["conf"] += 1
                if len(agg["examples"]) < 20:
                    agg["examples"].append({"repo": repo, "gate": gate, "cls": cls,
                                            "file": c.get("file"), "line": c.get("line"),
                                            "chain": (v.get("chain") or "")[:220]})
        agg["repos"][repo] = {"cand": rc, "conf": rf}
        print(f"{repo}: cand={rc} conf={rf}", flush=True)
    agg["per_class"] = dict(agg["per_class"])
    agg["per_gate"] = dict(agg["per_gate"])
    json.dump(agg, open(OUT, "w"), ensure_ascii=False, indent=2)
    rate = agg["conf"] / max(1, agg["cand"])
    print(f"BLIND_DONE repos={len(agg['repos'])} cand={agg['cand']} conf={agg['conf']} "
          f"confirm_rate={rate:.2f} per_gate={agg['per_gate']}")


if __name__ == "__main__":
    main()
