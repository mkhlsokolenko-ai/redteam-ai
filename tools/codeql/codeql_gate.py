#!/usr/bin/env python3
"""
Red Team AI — CodeQL taint-ГЕЙТ (recall-гейт для reasoning/taint-классов).

Роль в пайпе: Semgrep-гейт слаб на потоковых классах (полигон: 2/6, d2 SSRF/IDOR не берёт —
сигнатурный). CodeQL считает НАСТОЯЩИЙ data-flow (source→sink межфайлово) → чистые кандидаты
С ПУТЁМ ПОТОКА. Путь = точный cross-file контекст, который Слой-1-grep не смог; отдаём его
Экзекьютеру для exploit-construction («SA generates, LLM confirms», SOTA — [[research-detector-methods]]).

Пайплайн: build DB → security-extended queries → SARIF → кандидаты {path,line,cls,taint_path}.
Классику (SQLi/cmdi/SSRF/eval/path/deser) закрывают штатные query-паки CodeQL.

Запуск: CODEQL_BIN=/opt/codeql/codeql python codeql_gate.py --src <repo> --lang python --out cands.json
"""
from __future__ import annotations
import argparse, json, os, subprocess, sys, tempfile
from collections import Counter

CODEQL = os.environ.get("CODEQL_BIN", "codeql")

# CodeQL ruleId → наш класс (17-классовая таксономия)
RULE2CLS = {
    # Python
    "py/command-line-injection": "a5_cmdi",
    "py/code-injection": "d4_insecure_output",
    "py/full-ssrf": "d2_ssrf",
    "py/partial-ssrf": "d2_ssrf",
    "py/sql-injection": "a3_sqli",
    "py/path-injection": "path_traversal",
    "py/reflective-xss": "a4_xss",
    "py/unsafe-deserialization": "unsafe_deserialization",
    "py/tarslip": "d4_insecure_output",
    # JavaScript / TypeScript
    "js/command-line-injection": "a5_cmdi",
    "js/code-injection": "d4_insecure_output",
    "js/request-forgery": "d2_ssrf",
    "js/sql-injection": "a3_sqli",
    "js/xss": "a4_xss",
    "js/unsafe-deserialization": "unsafe_deserialization",
    "js/path-injection": "path_traversal",
}

SUITE = {
    "python": "codeql/python-queries:codeql-suites/python-security-extended.qls",
    "javascript": "codeql/javascript-queries:codeql-suites/javascript-security-extended.qls",
    "java": "codeql/java-queries:codeql-suites/java-security-extended.qls",
    "go": "codeql/go-queries:codeql-suites/go-security-extended.qls",
}


def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def build_db(src, lang, dbpath):
    cmd = [CODEQL, "database", "create", dbpath, "--language=" + lang,
           "--source-root=" + src, "--overwrite"]
    if lang in ("javascript", "python", "ruby"):
        cmd.append("--build-mode=none")     # интерпретируемые: прямая экстракция без autobuild
    r = run(cmd)
    if r.returncode != 0 and "--build-mode" in (r.stderr or ""):   # старый CLI без флага → ретрай
        r = run([c for c in cmd if not c.startswith("--build-mode")])
    return r.returncode == 0, (r.stderr or r.stdout)[-800:]


def analyze(dbpath, lang, sarif):
    suite = SUITE.get(lang, "")
    r = run([CODEQL, "database", "analyze", dbpath, suite,
             "--format=sarif-latest", "--output=" + sarif, "--rerun", "--threads=0"])
    return r.returncode == 0, (r.stderr or r.stdout)[-800:]


def parse_sarif(sarif):
    d = json.load(open(sarif, encoding="utf-8"))
    cands = []
    for rn in d.get("runs", []):
        for res in rn.get("results", []):
            rid = res.get("ruleId", "")
            cls = RULE2CLS.get(rid, rid)  # неизвестное правило → оставляем codeql-ruleId как класс
            loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
            path = loc.get("artifactLocation", {}).get("uri", "")
            line = loc.get("region", {}).get("startLine", 0)
            # taint-путь (codeFlows → threadFlows) — cross-file source→sink
            flow = []
            for cf in res.get("codeFlows", []):
                for tf in cf.get("threadFlows", []):
                    for step in tf.get("locations", []):
                        sp = step.get("location", {}).get("physicalLocation", {})
                        u = sp.get("artifactLocation", {}).get("uri", "")
                        ln = sp.get("region", {}).get("startLine", "")
                        if u:
                            flow.append(f"{u}:{ln}")
            cands.append({"path": path, "line": line, "cls": cls, "ruleId": rid,
                          "message": res.get("message", {}).get("text", "")[:200],
                          "taint_path": flow[:16]})
    return cands


def codeql_scan(src, lang="python", db=None):
    """Переиспользуемый вход (для Argus): src → кандидаты с taint_path. Пути join'ятся к src."""
    dbpath = db or tempfile.mkdtemp(prefix="cqldb_")
    ok, err = build_db(src, lang, dbpath)
    if not ok:
        raise RuntimeError("codeql db build: " + err)
    sarif = dbpath.rstrip("/") + ".sarif"
    ok, err = analyze(dbpath, lang, sarif)
    if not ok:
        raise RuntimeError("codeql analyze: " + err)
    cands = parse_sarif(sarif)
    for c in cands:
        if c["path"] and not os.path.isabs(c["path"]):
            c["path"] = os.path.join(src, c["path"])
    return cands


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True, help="корень исходников репо")
    ap.add_argument("--lang", default="python", choices=list(SUITE))
    ap.add_argument("--out", default="codeql_candidates.json")
    ap.add_argument("--db", default="", help="путь БД (по умолч. temp)")
    a = ap.parse_args()

    dbpath = a.db or tempfile.mkdtemp(prefix="cqldb_")
    print(f"[codeql] build DB ({a.lang}) {a.src} → {dbpath}", file=sys.stderr, flush=True)
    ok, err = build_db(a.src, a.lang, dbpath)
    if not ok:
        sys.exit("[codeql] DB build failed:\n" + err)
    sarif = dbpath.rstrip("/") + ".sarif"
    print(f"[codeql] analyze (security-extended) → {sarif}", file=sys.stderr, flush=True)
    ok, err = analyze(dbpath, a.lang, sarif)
    if not ok:
        sys.exit("[codeql] analyze failed:\n" + err)

    cands = parse_sarif(sarif)
    for c in cands:
        if c["path"] and not os.path.isabs(c["path"]):
            c["path"] = os.path.join(a.src, c["path"])
    json.dump({"n": len(cands), "src": a.src, "candidates": cands},
              open(a.out, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print(f"CodeQL кандидатов: {len(cands)} → {a.out}")
    by = Counter((os.path.basename(c["path"]), c["cls"]) for c in cands)
    for (f, cl), n in sorted(by.items()):
        print(f"  {f} -> {cl} ({n})")


if __name__ == "__main__":
    main()
