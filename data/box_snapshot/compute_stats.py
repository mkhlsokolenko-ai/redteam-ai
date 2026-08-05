# -*- coding: utf-8 -*-
import json, io

def rl(f):
    return [json.loads(l) for l in io.open(f, encoding="utf-8") if l.strip()]

def is_tp(path):
    p = (path or "").replace("\\", "/")
    return ("open-computer/services/extensions/" in p
            or "open-computer/cli/src/" in p
            or "aibitat/plugins/" in p)

# --- ground-truth TP среди 196 prefiltered кандидатов (агентный exec) ---
import re
NOISE = re.compile(r"(?xi)(^|/)(node_modules|vendor|dist|build|out|\.git|\.venv|venv|site-packages|__pycache__)/|(^|/)(tests?|__tests__|__mocks__|e2e|spec|specs|fixtures?|testdata)/|\.(test|spec)\.[cm]?[jt]sx?$|(^|/)test_[^/]*\.py$|_test\.py$|(^|/)conftest\.py$|(^|/)(scripts?|config|\.github|\.husky|migrations?|seeders?)/|\.config\.[cm]?[jt]s$|(webpack|rollup|vite|jest|babel|eslint|prettier)\.config|(^|/)(docs?|examples?|samples?|demos?|benchmarks?)/|\.(md|mdx|ipynb|rst)$|providers/vdb[-/]|vectordbproviders|/dev-proxy/|stress[-_]test|(^|/)mock")
CODE_EXT = (".py", ".ts", ".tsx", ".js", ".jsx", ".mjs")
fnd = json.load(io.open("prodrepo_findings.json", encoding="utf-8"))
cand = {}
for r in fnd.get("results", []):
    cls = r.get("extra", {}).get("metadata", {}).get("class"); p = r.get("path", "")
    if cls and p.endswith(CODE_EXT) and not NOISE.search(p.replace("\\", "/")):
        cand.setdefault((p, cls), 1)
GT = {(p, c) for (p, c) in cand if is_tp(p)}
GTn = len(GT)
print("Кандидатов (prefiltered): %d | ground-truth реальных TP (агентный exec): %d\n" % (len(cand), GTn))

def score(name, survs):
    keys = {(s["path"], s["cls"]) for s in survs}
    tp = sum(1 for k in keys if is_tp(k[0]))
    fp = len(keys) - tp
    P = tp / len(keys) if keys else 0.0
    R = tp / GTn if GTn else 0.0
    F = 2 * P * R / (P + R) if P + R else 0.0
    print("  %-14s surv=%-3d TP=%-2d FP=%-3d  P=%.2f R=%.2f F1=%.2f" % (name, len(keys), tp, fp, P, R, F))

print("=== REAL-REPO (3 prod-репо, ai-native кандидаты) ===")
score("RedTeam(лок)", rl("data/argus/prodrepo_strict_pf.jsonl"))
fp = json.load(io.open("data/bench/frontier_prod.json", encoding="utf-8"))
for m, d in fp["models"].items():
    score(m, d["survivors"])

print("\n=== HELD-OUT (synthetic, все 17, macro) ===")
for tag, f in [("RedTeam balanced", "data/bench/redteam_balanced_heldout.json"),
               ("Mistral soft",     "data/bench/executor_heldout_mistral24.json"),
               ("Sonnet-exploit",   "data/bench/executor_heldout.json"),
               ("GLM-5.2",          "data/bench/glm_heldout.json")]:
    try:
        d = json.load(io.open(f, encoding="utf-8"))
        mP = d.get("macro_P", d.get("macro_p")); mR = d.get("macro_R", d.get("macro_r")); mF = d.get("macro_F1", d.get("macro_f1"))
        print("  %-16s P=%.3f R=%.3f F1=%.3f" % (tag, mP or 0, mR or 0, mF or 0))
    except Exception as e:
        print("  %-16s нет (%s)" % (tag, e))
