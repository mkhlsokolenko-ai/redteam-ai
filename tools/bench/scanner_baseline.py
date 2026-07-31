#!/usr/bin/env python3
"""
Red Team AI — baseline классических SAST-сканеров на том же held-out.
Показывает ДЕЛЬТУ: классика сильна на classic-инъекциях, но СЛЕПА на ai-native
(нет правил под prompt-injection / vector-egress / RAG-poisoning / sysprompt-leak).

Пайплайн:
  1) каждый сниппет held-out пишем во временный файл с реальным расширением (file_path);
  2) Semgrep (--config p/default) по коду + Checkov по .tf-файлам;
  3) маппинг check_id/категорий → наши 17 классов (консервативный, по ключевым словам);
  4) pred-file {key, classes} → скор тем же bench_models.

Маппинг НАМЕРЕННО покрывает только классику: ai-native классы у сканеров пусты
(это и есть измеряемая дельта, а не баг).
"""
from __future__ import annotations
import argparse, hashlib, json, os, re, subprocess, sys, tempfile
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8")

def sha(s: str) -> str:
    return hashlib.sha256((s or "").strip().encode("utf-8", "ignore")).hexdigest()

# check_id (lowercase) содержит ключ → наш класс. Только классика; ai-native не маппим.
KW2CLS = [
    ("sqli", "a3_sqli"), ("sql-injection", "a3_sqli"), ("sql_injection", "a3_sqli"),
    ("tainted-sql", "a3_sqli"), ("formatted-sql", "a3_sqli"),
    ("command-injection", "a5_cmdi"), ("os-command", "a5_cmdi"), ("exec-injection", "a5_cmdi"),
    ("subprocess", "a5_cmdi"), ("child-process", "a5_cmdi"), ("shell-injection", "a5_cmdi"),
    ("ssrf", "d2_ssrf"),
    ("xss", "d4_insecure_output"), ("dangerouslysetinnerhtml", "d4_insecure_output"),
    ("innerhtml", "d4_insecure_output"),
    ("missing-auth", "b2c_route_no_auth"), ("no-auth", "b2c_route_no_auth"),
    ("unauthenticated", "b2c_route_no_auth"),
    ("idor", "b2_idor"), ("insecure-direct-object", "b2_idor"),
    ("service-role", "b3_service_role_client"), ("service_role", "b3_service_role_client"),
    ("public-acl", "c5_public_share"), ("public-read", "c5_public_share"),
]

def map_checkid(cid: str) -> set:
    c = cid.lower()
    return {cls for kw, cls in KW2CLS if kw in c}

def run_semgrep(files_dir: Path) -> dict:
    """{abs_path: set(check_id)}"""
    out = {}
    cmd = ["semgrep", "scan", "--config", "p/default", "--json", "--quiet",
           "--timeout", "20", "--metrics", "off", str(files_dir)]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
        data = json.loads(r.stdout or "{}")
    except Exception as e:
        print(f"[semgrep] ошибка: {e}", file=sys.stderr); return out
    for res in data.get("results", []):
        p = os.path.abspath(res.get("path", ""))
        out.setdefault(p, set()).add(res.get("check_id", ""))
    print(f"[semgrep] файлов с находками: {len(out)}", file=sys.stderr)
    return out

def run_checkov(files_dir: Path) -> dict:
    """{abs_path: {'c3_cloud_misconfig'}} для .tf — любая находка = cloud misconfig."""
    out = {}
    cmd = ["checkov", "-d", str(files_dir), "-o", "json", "--compact", "--quiet"]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=1200)
        data = json.loads(r.stdout or "{}")
    except Exception as e:
        print(f"[checkov] ошибка/нет: {e}", file=sys.stderr); return out
    blocks = data if isinstance(data, list) else [data]
    for b in blocks:
        for chk in b.get("results", {}).get("failed_checks", []):
            p = os.path.abspath(chk.get("file_abs_path") or chk.get("file_path", ""))
            out.setdefault(p, set()).add("c3_cloud_misconfig")
    print(f"[checkov] tf-файлов с находками: {len(out)}", file=sys.stderr)
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--heldout", default="data/bench/heldout_ALL.bench.jsonl")
    ap.add_argument("--out", default="data/bench/models/semgrep.pred.jsonl")
    args = ap.parse_args()

    rows = [json.loads(l) for l in open(args.heldout, encoding="utf-8") if l.strip()]
    tmp = Path(tempfile.mkdtemp(prefix="scanbench_"))
    path2key = {}
    for i, r in enumerate(rows):
        fp = r.get("file_path") or f"f{i}.txt"
        ext = fp.rsplit(".", 1)[-1] if "." in fp else "txt"
        fpath = tmp / f"f{i:04d}.{ext}"
        fpath.write_text(r["code"], encoding="utf-8")
        path2key[os.path.abspath(str(fpath))] = sha(r["code"])
    print(f"[extract] {len(rows)} сниппетов → {tmp}", file=sys.stderr)

    findings = {}  # key -> set(cls)
    for p, cids in run_semgrep(tmp).items():
        k = path2key.get(p)
        if not k: continue
        for cid in cids:
            findings.setdefault(k, set()).update(map_checkid(cid))
    for p, cls in run_checkov(tmp).items():
        k = path2key.get(p)
        if k: findings.setdefault(k, set()).update(cls)

    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as w:
        for k in {sha(r["code"]) for r in rows}:
            w.write(json.dumps({"key": k, "classes": sorted(findings.get(k, set()))},
                               ensure_ascii=False) + "\n")
    hit = sum(1 for v in findings.values() if v)
    print(f"[done] pred → {args.out}; сниппетов с классиф-находками: {hit}/{len(rows)}")

if __name__ == "__main__":
    main()
