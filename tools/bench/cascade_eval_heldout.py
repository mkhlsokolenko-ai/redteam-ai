#!/usr/bin/env python3
"""ПОЛНЫЙ каскад (детектор v3 → судья-Экзекьютер триаж+rich) на held-out → recall/precision.
Воспроизводит serve_scan-логику для одиночных сниппетов. key=sha256(code.strip())."""
import json, sys, hashlib, urllib.request

HOUND = "http://127.0.0.1:8902"
EXEC = "http://127.0.0.1:8904"
THRESH = 0.2
CLASSIC = {"a3_sqli","a5_cmdi","b1_missing_rls","b2_idor","b2c_route_no_auth","b3_service_role_client","c3_cloud_misconfig","c5_public_share","d2_ssrf"}
AI = {"b5_prompt_injection","b7_agent_tools","b8_sandbox_escape","c1_embed_egress","c2_vector_egress","d3_rag_ingest","d4_insecure_output","d5_sysprompt_leak"}
ALL = CLASSIC | AI


def sha(s): return hashlib.sha256((s or "").strip().encode("utf-8","ignore")).hexdigest()


def post(url, path, payload, timeout=180):
    req = urllib.request.Request(url+path, data=json.dumps(payload).encode(),
                                 headers={"Content-Type":"application/json"})
    return json.loads(urllib.request.urlopen(req, timeout=timeout).read())


def chunks(lst, n):
    for i in range(0, len(lst), n): yield lst[i:i+n]


def main():
    test = sys.argv[1] if len(sys.argv)>1 else "data/bench/big_heldout.jsonl"
    out = sys.argv[2] if len(sys.argv)>2 else "data/bench/cascade_heldout.pred.jsonl"
    rows = [json.loads(l) for l in open(test,encoding="utf-8") if l.strip()]
    print(f"[cascade] {len(rows)} примеров", flush=True)

    # 1) ДЕТЕКТОР v3 (батчами) → кандидаты
    cand = []  # (row_idx, cls, code)
    for ci, ch in enumerate(chunks(rows, 32)):
        res = post(HOUND, "/surface_batch", {"items":[{"code":r["code"]} for r in ch]}).get("results",[])
        base = ci*32
        for k, r in enumerate(res):
            for cls in r.get("classes",[]):
                if cls in ALL:
                    cand.append((base+k, cls, rows[base+k]["code"]))
        print(f"  детектор {min((ci+1)*32,len(rows))}/{len(rows)} → канд {len(cand)}", flush=True)

    # 2) ТРИАЖ (permissive) на всех кандидатах
    tri = []
    for ch in chunks(cand, 64):
        items = [{"class":c[1], "code":c[2]} for c in ch]
        tri += post(EXEC, "/executor_triage_batch", {"items":items}).get("results",[])
    survivors = [i for i,(c,tv) in enumerate(zip(cand,tri)) if tv.get("exploitable") or (tv.get("confidence") or 0)>=THRESH]
    print(f"  триаж: {len(survivors)}/{len(cand)} прошли", flush=True)

    # 3) RICH (финальный exploitable) на прошедших
    confirmed = set()  # (row_idx, cls)
    surv_items = [{"class":cand[i][1], "code":cand[i][2]} for i in survivors]
    rich = []
    for ch in chunks(surv_items, 64):
        rich += post(EXEC, "/executor_batch", {"items":ch}).get("results",[])
    for i, rv in zip(survivors, rich):
        if rv.get("exploitable"):
            confirmed.add((cand[i][0], cand[i][1]))
    print(f"  rich: {len(confirmed)} подтверждено", flush=True)

    # 4) pred-file
    pred = {}
    for ri, cls in confirmed:
        pred.setdefault(ri, set()).add(cls)
    with open(out,"w",encoding="utf-8") as f:
        for i, r in enumerate(rows):
            f.write(json.dumps({"key":sha(r["code"]), "classes":sorted(pred.get(i,set()))}, ensure_ascii=False)+"\n")
    print(f"-> {out}", flush=True)


if __name__ == "__main__":
    main()
