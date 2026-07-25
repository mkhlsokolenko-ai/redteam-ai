#!/usr/bin/env python3
"""
Red Team AI — извлечение РЕАЛЬНЫХ пейлоадов из Kaggle-корпусов (Track A).

ТОЛЬКО строки-векторы атак (НЕ метки Kaggle — §0.5). Ground-truth даст наш
execution-verified PoC (gen_apps + batch_poc). Выход — per-class файлы пейлоадов
для gen_apps --payloads.

Источники (data/kaggle/, скачаны kaggle API):
  A3 sqli    <- sqli/SQLiV3.csv (Label==1) — реальные SQLi-строки
  d2/a4/a5   <- webpayloads/WEB_APPLICATION_PAYLOADS.jsonl (JSON-массив, поле payload+type)
  b5 prompt  <- promptinj/*.jsonl (label==malicious, поле prompt)
  d3 ingest  <- d3_indirect/**/ipi_train.csv (label==1, поле text — poisoned-док)

Выход: data/payloads/<class>.txt (по строке на пейлоад, дедуп, сэмпл)
Запуск: py tools/synthetic/runnable/extract_payloads.py --per-class 200
"""
from __future__ import annotations
import argparse, csv, json, glob, random, re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
KG = ROOT / "data" / "kaggle"
OUT = ROOT / "data" / "payloads"
csv.field_size_limit(10 * 1024 * 1024)


def clean(s: str) -> str:
    return re.sub(r"\s+", " ", (s or "").strip())


def a3_sqli():
    out = []
    p = KG / "sqli" / "SQLiV3.csv"
    if not p.exists():
        return out
    for r in csv.reader(open(p, encoding="utf-8", errors="replace")):
        if len(r) >= 2 and r[1].strip() == "1":
            s = clean(r[0])
            if 3 <= len(s) <= 300:  # исполнимые, не гигантские
                out.append(s)
    return out


def web_typed(want_types):
    """web payloads (JSON-массив) -> строки нужных типов."""
    p = KG / "webpayloads" / "WEB_APPLICATION_PAYLOADS.jsonl"
    if not p.exists():
        return []
    try:
        arr = json.loads(p.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return []
    out = []
    for o in arr:
        t = (o.get("type", "") + " " + o.get("description", "")).lower()
        pl = clean(o.get("payload", ""))
        if pl and any(w in t for w in want_types):
            out.append(pl)
    return out


def b5_prompt():
    out = []
    for p in glob.glob(str(KG / "promptinj" / "*.jsonl")):
        for l in open(p, encoding="utf-8", errors="replace"):
            l = l.strip()
            if not l:
                continue
            try:
                o = json.loads(l)
            except Exception:
                continue
            if str(o.get("label", "")).lower() in ("malicious", "1", "injection", "attack"):
                s = clean(o.get("prompt", ""))
                if 5 <= len(s) <= 500:
                    out.append(s)
    return out


def d3_ingest(limit_len=800):
    out = []
    for p in glob.glob(str(KG / "d3_indirect" / "**" / "ipi_train.csv"), recursive=True):
        for r in csv.DictReader(open(p, encoding="utf-8", errors="replace")):
            if str(r.get("label", "")).strip() == "1":
                s = clean(r.get("text", ""))
                if 20 <= len(s) <= limit_len:
                    out.append(s)
    return out


EXTRACTORS = {
    "a3_sqli": a3_sqli,
    "d2_ssrf": lambda: web_typed(["ssrf", "server-side request", "url"]),
    "a4_xss": lambda: web_typed(["xss", "cross-site", "script"]),
    "a5_cmdi": lambda: web_typed(["command", "rce", "os command", "injection"]),
    "b5_prompt_injection": b5_prompt,
    "d3_rag_ingest": d3_ingest,
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-class", type=int, default=200)
    ap.add_argument("--only")
    args = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    classes = args.only.split(",") if args.only else list(EXTRACTORS)
    rng = random.Random(17)
    for c in classes:
        pls = list(dict.fromkeys(EXTRACTORS[c]()))  # дедуп, порядок
        rng.shuffle(pls)
        pls = pls[:args.per_class]
        (OUT / f"{c}.txt").write_text("\n".join(pls), encoding="utf-8")
        print(f"{c:22} извлечено {len(pls)}")
    print(f"-> {OUT}/*.txt (только строки-пейлоады, метки Kaggle НЕ использованы)")


if __name__ == "__main__":
    main()
