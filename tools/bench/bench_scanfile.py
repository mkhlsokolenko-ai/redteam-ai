#!/usr/bin/env python3
"""Честный замер РЕАЛЬНОГО интеграционного пути /scan-file (full_gate: Semgrep+Гончая+Codestral+
supply+isolation, deep=+судья) на held-out. В ОТЛИЧИЕ от bench_pipeline_full (который бил в
/surface_batch+/executor мимо full_gate) — меряет то, что реально отдаёт CLI/hook/MCP/CI.

Запуск на боксе: .venv/bin/python tools/bench/bench_scanfile.py [--deep] [--n N]
"""
import argparse
import collections
import json
import time
import urllib.request

BENCH = "/root/RedTeam/data/bench/heldout_ALL.bench.jsonl"
SCANFILE = "http://127.0.0.1:8910/scan-file"
TAXO = {"a3_sqli", "a5_cmdi", "b1_missing_rls", "b2_idor", "b2c_route_no_auth", "b3_service_role_client",
        "b5_prompt_injection", "b7_agent_tools", "b8_sandbox_escape", "c1_embed_egress", "c2_vector_egress",
        "c3_cloud_misconfig", "c5_public_share", "d2_ssrf", "d3_rag_ingest", "d4_insecure_output", "d5_sysprompt_leak"}


def post(code, deep):
    req = urllib.request.Request(SCANFILE, data=json.dumps({"code": code, "filename": "s.py", "deep": deep}).encode(),
                                 headers={"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(req, timeout=300))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--deep", action="store_true")
    ap.add_argument("--n", type=int, default=0)
    a = ap.parse_args()
    lines = [json.loads(l) for l in open(BENCH, encoding="utf-8") if l.strip()]
    if a.n:
        lines = lines[:a.n]
    tp, fp, fn = collections.Counter(), collections.Counter(), collections.Counter()
    t0 = time.time()
    for i, r in enumerate(lines):
        gold = set(c for c in (r.get("classes") or []) if c in TAXO)
        try:
            res = post(r["code"], deep=a.deep)
        except Exception as e:
            print(f"  [{i}] fail: {e}"); continue
        preds = res.get("findings", [])
        if a.deep:                                   # deep: только подтверждённые судьёй
            pred = set(f.get("cls") for f in preds if f.get("cls") in TAXO and f.get("confirmed") is not False)
        else:
            pred = set(f.get("cls") for f in preds if f.get("cls") in TAXO)
        for c in gold:
            (tp if c in pred else fn)[c] += 1
        for c in pred - gold:
            fp[c] += 1
        if (i + 1) % 40 == 0:
            print(f"  ...{i+1}/{len(lines)} ({time.time()-t0:.0f}s)")
    classes = set(tp) | set(fn)
    f1s = []
    print(f"\n=== /scan-file {'DEEP (full_gate+судья)' if a.deep else 'FAST (full_gate)'} · n={len(lines)} ===")
    for c in sorted(classes):
        p = tp[c] / (tp[c] + fp[c]) if (tp[c] + fp[c]) else 0.0
        rc = tp[c] / (tp[c] + fn[c]) if (tp[c] + fn[c]) else 0.0
        f1 = 2 * p * rc / (p + rc) if (p + rc) else 0.0
        f1s.append(f1)
        print(f"  {c:26} n={tp[c]+fn[c]:2} P={p:.3f} R={rc:.3f} F1={f1:.3f}")
    TP, FP, FN = sum(tp.values()), sum(fp.values()), sum(fn.values())
    mp = TP / (TP + FP) if (TP + FP) else 0.0
    mr = TP / (TP + FN) if (TP + FN) else 0.0
    mf = 2 * mp * mr / (mp + mr) if (mp + mr) else 0.0
    macro = sum(f1s) / len(f1s) if f1s else 0.0
    print(f"\n  MICRO: P={mp:.3f} R={mr:.3f} F1={mf:.3f}  |  MACRO-F1={macro:.3f}")
    print(f"  [время] {time.time()-t0:.0f}s на {len(lines)} ({(time.time()-t0)/max(len(lines),1):.1f}s/файл)")


if __name__ == "__main__":
    main()
