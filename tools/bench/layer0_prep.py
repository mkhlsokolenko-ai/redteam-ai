#!/usr/bin/env python3
"""Слой-0 триаж-preprocess: semgrep custom-правила → (sha, class) candidate-пары (survivor-формат)
для Верификатор-триажа. class берётся из metadata.class правила."""
import argparse, hashlib, json, os, subprocess, sys, tempfile
from pathlib import Path


def sha(s: str) -> str:
    return hashlib.sha256((s or "").strip().encode("utf-8", "ignore")).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--test", default="data/bench/heldout_ALL.bench.jsonl")
    ap.add_argument("--rules", required=True, help="comma-список custom rule-файлов (с metadata.class)")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    rows = [json.loads(l) for l in open(a.test, encoding="utf-8") if l.strip()]
    tmp = Path(tempfile.mkdtemp(prefix="l0_"))
    fn2sha = {}
    for i, r in enumerate(rows):
        fp = r.get("file_path", "f.txt")
        ext = "".join(c for c in (fp.rsplit(".", 1)[-1] if "." in fp else "txt") if c.isalnum())[:5] or "txt"
        name = f"f{i:04d}.{ext}"
        (tmp / name).write_text(r["code"], encoding="utf-8")
        fn2sha[name] = sha(r["code"])

    cmd = ["semgrep", "scan"]
    for c in a.rules.split(","):
        cmd += ["--config", c.strip()]
    cmd += ["--json", "--quiet", "--no-git-ignore", "--timeout", "25",
            "--max-target-bytes", "3000000", str(tmp)]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
    if not res.stdout.strip():
        print("[semgrep] пусто:\n" + res.stderr[-1500:], file=sys.stderr); sys.exit(1)
    data = json.loads(res.stdout)

    pairs = set()
    for f in data.get("results", []):
        cls = f.get("extra", {}).get("metadata", {}).get("class")
        fn = os.path.basename(f["path"])
        if cls and fn in fn2sha:
            pairs.add((fn2sha[fn], cls))
    with open(a.out, "w", encoding="utf-8") as w:
        for s, c in sorted(pairs):
            w.write(json.dumps({"key": s, "cls": c, "vuln": True}) + "\n")
    print(f"[layer0] candidate-пар (sha,cls)={len(pairs)} → {a.out}", file=sys.stderr)


if __name__ == "__main__":
    main()
