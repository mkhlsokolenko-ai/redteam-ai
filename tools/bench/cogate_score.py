#!/usr/bin/env python3
"""
Red Team AI — co-gate + scoring: декоррелир. второй судья (Gemma-12B zero-shot ⊥Mistral)
рефьютит survivors первого судьи → precision-подъём thorough-тира.

Вход: survivors-jsonl (path,line,cls,code) — выхлоп Mistral-Экзекьютера (crossfile_seeds.jsonl).
Процесс: каждый survivor POST → verifier /executor (Gemma, mode=refute) → оставляем только
Gemma-CONFIRMED. Скорим precision/recall/F1 ДО и ПОСЛЕ co-gate против GT (is_tp по путям).

Запуск: python cogate_score.py --survivors data/argus/crossfile_seeds.jsonl \
          --verifier-url http://127.0.0.1:8905 --findings prodrepo_findings.json
"""
from __future__ import annotations
import argparse, json, io, re, urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

# GT (агентный exec) — те же пути, что compute_stats.py
def is_tp(path):
    p = (path or "").replace("\\", "/")
    return ("open-computer/services/extensions/" in p or "open-computer/cli/src/" in p
            or "aibitat/plugins/" in p)

NOISE = re.compile(r"(?xi)(^|/)(node_modules|vendor|dist|build|out|\.git|\.venv|venv|site-packages|__pycache__)/|(^|/)(tests?|__tests__|__mocks__|e2e|spec|specs|fixtures?|testdata)/|\.(test|spec)\.[cm]?[jt]sx?$|(^|/)test_[^/]*\.py$|_test\.py$|(^|/)conftest\.py$|(^|/)(scripts?|config|\.github|\.husky|migrations?|seeders?)/|\.config\.[cm]?[jt]s$|(webpack|rollup|vite|jest|babel|eslint|prettier)\.config|(^|/)(docs?|examples?|samples?|demos?|benchmarks?)/|\.(md|mdx|ipynb|rst)$|providers/vdb[-/]|vectordbproviders|/dev-proxy/|stress[-_]test|(^|/)mock")
CODE_EXT = (".py", ".ts", ".tsx", ".js", ".jsx", ".mjs")


def gtn(findings):
    fnd = json.load(io.open(findings, encoding="utf-8"))
    cand = {}
    for r in fnd.get("results", []):
        cls = r.get("extra", {}).get("metadata", {}).get("class"); p = r.get("path", "")
        if cls and p.endswith(CODE_EXT) and not NOISE.search(p.replace("\\", "/")):
            cand.setdefault((p, cls), 1)
    return sum(1 for (p, c) in cand if is_tp(p))


def judge(url, cls, code, timeout=200):
    body = json.dumps({"class": cls, "code": code[:11000]}).encode()
    req = urllib.request.Request(url.rstrip("/") + "/executor", data=body,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return bool(json.loads(r.read()).get("exploitable"))
    except Exception:
        return None


def score(name, keys, GTn):
    tp = sum(1 for k in keys if is_tp(k[0]))
    fp = len(keys) - tp
    P = tp / len(keys) if keys else 0.0
    R = tp / GTn if GTn else 0.0
    F = 2 * P * R / (P + R) if P + R else 0.0
    print(f"  {name:22} surv={len(keys):<3} TP={tp:<2} FP={fp:<3} P={P:.2f} R={R:.2f} F1={F:.2f}")
    return P, R, F


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--survivors", required=True, help="jsonl первого судьи (path,line,cls,code)")
    ap.add_argument("--verifier-url", default="http://127.0.0.1:8905")
    ap.add_argument("--findings", default="prodrepo_findings.json")
    ap.add_argument("--workers", type=int, default=3)
    ap.add_argument("--out", default="")
    a = ap.parse_args()

    surv = [json.loads(l) for l in io.open(a.survivors, encoding="utf-8") if l.strip()]
    GTn = gtn(a.findings)
    pre_keys = {(s["path"], s["cls"]) for s in surv}
    print(f"survivors(1-й судья)={len(surv)} уник={len(pre_keys)} | GT(агентный exec)={GTn}\n")

    # co-gate: Gemma рефьютит
    confirmed = []
    with ThreadPoolExecutor(max_workers=a.workers) as ex:
        futs = {ex.submit(judge, a.verifier_url, s["cls"], s.get("code", "")): s for s in surv}
        for fut in as_completed(futs):
            s = futs[fut]
            if fut.result():
                confirmed.append(s)
    post_keys = {(s["path"], s["cls"]) for s in confirmed}

    print("=== ДО co-gate (только Mistral+Слой-1) ===")
    p0 = score("Mistral+Layer1", pre_keys, GTn)
    print("=== ПОСЛЕ co-gate (∩ Gemma-refute) ===")
    p1 = score("+ Gemma co-gate", post_keys, GTn)
    print(f"\nΔprecision = {p1[0]-p0[0]:+.2f} | Δrecall = {p1[1]-p0[1]:+.2f} | ΔF1 = {p1[2]-p0[2]:+.2f}")

    if a.out:
        json.dump({"GTn": GTn, "pre": {"n": len(pre_keys), "P": p0[0], "R": p0[1], "F1": p0[2]},
                   "post": {"n": len(post_keys), "P": p1[0], "R": p1[1], "F1": p1[2]},
                   "confirmed": [{"path": s["path"], "cls": s["cls"]} for s in confirmed]},
                  io.open(a.out, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
        print(f"→ {a.out}")


if __name__ == "__main__":
    main()
