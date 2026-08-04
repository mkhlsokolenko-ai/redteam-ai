#!/usr/bin/env python3
"""
Слой-0 go/no-go: RAW candidate-recall Semgrep на held-out.
Вопрос: для истинных позитивов каждого класса — сколько Semgrep пометил ХОТЬ ЧЕМ-ТО
(любое правило)? Это ПОТОЛОК recall, который триаж-Верификатор сможет восстановить.
Если высокий на a3/a5/d2/d4 → рефрейм работает. Если низкий → нужны кастом/расширенные правила.
Наборы: p/ai-best-practices (AI-native!) + p/security-audit (taint classic) + p/default.
"""
import argparse, hashlib, json, os, subprocess, sys, tempfile
from pathlib import Path
from collections import Counter, defaultdict


def sha(s: str) -> str:
    return hashlib.sha256((s or "").strip().encode("utf-8", "ignore")).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--test", default="data/bench/heldout_ALL.bench.jsonl")
    ap.add_argument("--configs", default="p/ai-best-practices,p/security-audit,p/default")
    ap.add_argument("--out", default="data/bench/semgrep_candidates.json")
    a = ap.parse_args()

    rows = [json.loads(l) for l in open(a.test, encoding="utf-8") if l.strip()]
    tmp = Path(tempfile.mkdtemp(prefix="sg_cand_"))
    fn2row = {}
    for i, r in enumerate(rows):
        fp = r.get("file_path", "f.txt")
        ext = fp.rsplit(".", 1)[-1] if "." in fp else "txt"
        ext = "".join(c for c in ext if c.isalnum())[:5] or "txt"
        name = f"f{i:04d}.{ext}"
        (tmp / name).write_text(r["code"], encoding="utf-8")
        fn2row[name] = r
    print(f"[extract] {len(rows)} сниппетов → {tmp}", file=sys.stderr)

    cmd = ["semgrep", "scan"]
    for c in a.configs.split(","):
        cmd += ["--config", c.strip()]
    cmd += ["--json", "--quiet", "--no-git-ignore", "--timeout", "25",
            "--max-target-bytes", "3000000", str(tmp)]
    print("[semgrep] " + " ".join(cmd), file=sys.stderr)
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=5400)
    except Exception as e:
        print(f"[semgrep] ОШИБКА: {e}", file=sys.stderr); sys.exit(1)
    if not res.stdout.strip():
        print("[semgrep] пустой вывод. stderr:\n" + res.stderr[-2000:], file=sys.stderr); sys.exit(1)
    data = json.loads(res.stdout)

    hits = defaultdict(list)
    for f in data.get("results", []):
        hits[os.path.basename(f["path"])].append(f.get("check_id", "?"))

    CLASSIC = {"a3_sqli", "a5_cmdi", "b2_idor", "d2_ssrf", "b1_missing_rls",
               "b2c_route_no_auth", "b3_service_role_client"}
    pos = Counter(); hit = Counter()
    for name, r in fn2row.items():
        wc = r["weak_class"]
        if wc in r.get("classes", []):
            pos[wc] += 1
            if hits.get(name):
                hit[wc] += 1

    total = sum(len(v) for v in hits.values())
    files_any = sum(1 for f in hits if hits[f])
    print(f"\n[semgrep] всего находок={total}  файлов-с-находкой={files_any}/{len(rows)}")
    print("per-class RAW candidate-recall (истинные позитивы с ЛЮБОЙ находкой = потолок триажа):")
    out = {}
    for c in sorted(pos):
        rec = hit[c] / pos[c] if pos[c] else 0
        out[c] = [hit[c], pos[c], round(rec, 2)]
        print(f"  {c:24} {hit[c]:>2}/{pos[c]:>2} = {rec:.2f}  {'CLASSIC' if c in CLASSIC else 'ai'}")
    json.dump({"configs": a.configs, "total_findings": total,
               "files_with_any": files_any, "per_class_candidate_recall": out},
              open(a.out, "w"), ensure_ascii=False, indent=2)
    print(f"\n→ {a.out}")


if __name__ == "__main__":
    main()
