#!/usr/bin/env python3
"""Классик-детекция БЕЗ Gemma — только Semgrep (наши правила) по сниппетам held-out.
Нижняя граница символьного пути (CodeQL по сниппетам не тестируется — нужен репо). Сравнить с Gemma.
Запуск на боксе: python3 tools/bench/bench_semgrep_classic.py [cap]"""
import json, os, subprocess, sys, tempfile, time

CAP = int(sys.argv[1]) if len(sys.argv) > 1 else 25
SEMGREP = os.environ.get("SEMGREP_BIN", "/root/RedTeam/.venv/bin/semgrep")
RULES = os.environ.get("RULES_DIR", "/root/RedTeam/tools/semgrep-rules")
CLASSIC = {"a3_sqli", "a3_secret_leak", "a5_cmdi", "a5_ssrf", "b2_idor", "b2_broken_authz",
           "c1_missing_authz", "c5_path_traversal", "c3_cloud_misconfig", "c5_public_share"}
rows = [json.loads(l) for l in open("/root/RedTeam/data/bench/heldout_ALL.bench.jsonl", encoding="utf-8") if l.strip()]
pos, neg = [], []
for r in rows:
    tc = set(r.get("classes") or [])
    cc = tc & CLASSIC
    if cc:
        pos.append((r["code"], cc, r.get("file_path", "x.ts")))
    elif not tc:
        neg.append((r["code"], set(), r.get("file_path", "x.ts")))
pos = pos[:CAP]; neg = neg[:len(pos)]
sub = [(c, t, fp, True) for c, t, fp in pos] + [(c, t, fp, False) for c, t, fp in neg]


def semgrep_classes(code, path):
    ext = os.path.splitext(path)[1] or ".ts"
    fp = tempfile.NamedTemporaryFile("w", suffix=ext, delete=False, encoding="utf-8")
    fp.write(code); fp.close()
    cls = set()
    try:
        r = subprocess.run([SEMGREP, "--config", RULES, "--json", "--quiet", "--timeout", "30", fp.name],
                           capture_output=True, timeout=90)
        d = json.loads(r.stdout.decode() or "{}")
        for res in d.get("results", []):
            cid = (res.get("check_id") or "").lower()
            for c in CLASSIC:
                if c in cid or c.split("_")[0] in cid.split("."):
                    cls.add(c)
    except Exception:
        pass
    finally:
        os.remove(fp.name)
    return cls


t0 = time.time()
TP = FP = FN = TN = 0
for code, tc, path, ispos in sub:
    pred = semgrep_classes(code, path)
    if ispos:
        TP += 1 if (tc & pred) else 0
        FN += 0 if (tc & pred) else 1
    else:
        FP += 1 if pred else 0
        TN += 1 if not pred else 0
dt = time.time() - t0
P = TP / (TP + FP) if TP + FP else 0.0
R = TP / (TP + FN) if TP + FN else 0.0
F1 = 2 * P * R / (P + R) if P + R else 0.0
print(f"Semgrep-only classic: {len(sub)} ({len(pos)}п/{len(neg)}н) за {dt:.0f}с")
print(f"  P={P:.2f} R={R:.2f} F1={F1:.2f} | TP{TP} FP{FP} FN{FN} TN{TN} | {dt/max(1,len(sub)):.2f}с/шт")
print("  (для сравнения: Gemma-12B classic P=0.40 R=0.32 F1=0.36)")
