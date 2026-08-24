#!/usr/bin/env python3
"""Прогон классик-детектора (:8903 /classic) по held-out → pred-file для сравнения с v3.
key = sha256(code.strip())."""
import json, sys, hashlib, urllib.request

URL = "http://127.0.0.1:8903/classic"
TEST = sys.argv[1] if len(sys.argv) > 1 else "data/bench/big_heldout.jsonl"
OUT = sys.argv[2] if len(sys.argv) > 2 else "data/bench/classic_heldout.pred.jsonl"


def sha(s):
    return hashlib.sha256((s or "").strip().encode("utf-8", "ignore")).hexdigest()


def classic(code):
    req = urllib.request.Request(URL, data=json.dumps({"code": code}).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        r = json.loads(urllib.request.urlopen(req, timeout=30).read())
        return [c for c in r.get("classes", []) if isinstance(c, str)]
    except Exception as e:
        return []


items = [json.loads(l) for l in open(TEST, encoding="utf-8") if l.strip()]
out = open(OUT, "w", encoding="utf-8")
for i, d in enumerate(items):
    cls = classic(d["code"])
    out.write(json.dumps({"key": sha(d["code"]), "classes": cls}, ensure_ascii=False) + "\n")
    out.flush()
    if (i + 1) % 50 == 0:
        print(f"{i+1}/{len(items)}", flush=True)
out.close()
print(f"-> {OUT}", flush=True)
