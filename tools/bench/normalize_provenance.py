#!/usr/bin/env python3
"""
Red Team AI — нормализация внешних provenance-источников в единый статик-код формат
для честного held-out бенча (путь A). Метки НЕ наши: из внешних авторитетов.

Выход (jsonl): {code, file_path, language, classes:[class_id...], label, label_source,
                provenance_ref, cwe}
- classes = наши class_id (пусто для негатива).
- label = "positive" | "negative" (у OWASP-Benchmark есть честные негативы).
- key бенча = sha256(code) считает уже bench_models.load_test — здесь не дублируем.

Источники этого прохода (СТАТИК-КОД, не рантайм):
  * SecurityEval  — 121 python, {ID:CWE-XXX, Insecure_code}; все позитивы.
  * OWASP-BenchmarkJava — java + expectedresults CSV (real_vuln true/false = поз+нег).
AI-native рантайм-источники (InjecAgent/AgentDojo/PoisonedRAG) сюда НЕ идут —
они для exec-бенча Экзекьютера (#27), см. PROVENANCE_GOLD_PLAN.md.
"""
from __future__ import annotations
import argparse, csv, json, re
from pathlib import Path

# CWE → наш class_id (строгий; неотображённые CWE пропускаем)
CWE_MAP = {"89": "a3_sqli", "78": "a5_cmdi", "77": "a5_cmdi", "918": "d2_ssrf"}
# категория OWASP-Benchmark → наш class_id
CAT_MAP = {"sqli": "a3_sqli", "cmdi": "a5_cmdi"}


def emit(o, rec):
    o.write(json.dumps(rec, ensure_ascii=False) + "\n")


def do_securityeval(src: Path, o) -> int:
    ds = src / "securityeval" / "dataset.jsonl"
    n = 0
    for line in open(ds, encoding="utf-8"):
        line = line.strip()
        if not line:
            continue
        r = json.loads(line)
        m = re.match(r"CWE-0*(\d+)", r.get("ID", ""))
        if not m:
            continue
        cls = CWE_MAP.get(m.group(1))
        if not cls:
            continue  # CWE вне нашей таксономии
        code = r.get("Insecure_code") or r.get("Prompt") or ""
        if not code.strip():
            continue
        emit(o, {
            "code": code, "file_path": r["ID"], "language": "python",
            "classes": [cls], "label": "positive",
            "label_source": "curated-securityeval", "provenance_ref": r["ID"],
            "cwe": m.group(1),
        })
        n += 1
    return n


def do_benchmarkjava(src: Path, o) -> int:
    base = src / "benchmarkjava"
    csvp = base / "expectedresults-1.2.csv"
    tdir = base / "src/main/java/org/owasp/benchmark/testcode"
    n = 0
    for row in csv.reader(open(csvp, encoding="utf-8")):
        if not row or row[0].startswith("#"):
            continue
        name, category, real, cwe = row[0].strip(), row[1].strip(), row[2].strip(), (row[3].strip() if len(row) > 3 else "")
        cls = CAT_MAP.get(category)
        if not cls:
            continue  # только sqli/cmdi покрывают нашу таксономию
        jf = tdir / f"{name}.java"
        if not jf.exists():
            continue
        code = jf.read_text(encoding="utf-8", errors="ignore")
        is_pos = real.lower() == "true"
        emit(o, {
            "code": code, "file_path": f"{name}.java", "language": "java",
            "classes": [cls] if is_pos else [],
            "label": "positive" if is_pos else "negative",
            "label_source": "curated-owasp-benchmark", "provenance_ref": name,
            "cwe": cwe,
        })
        n += 1
    return n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default="data/bench/provenance/sources")
    ap.add_argument("--out", default="data/bench/provenance/normalized/classic_static.jsonl")
    args = ap.parse_args()
    src = Path(args.src)
    outp = Path(args.out)
    outp.parent.mkdir(parents=True, exist_ok=True)

    counts = {}
    with open(outp, "w", encoding="utf-8") as o:
        counts["securityeval"] = do_securityeval(src, o)
        counts["benchmarkjava"] = do_benchmarkjava(src, o)

    # сводка по классам/лейблам
    per = {}
    for line in open(outp, encoding="utf-8"):
        r = json.loads(line)
        cls = r["classes"][0] if r["classes"] else "NEG"
        per[cls] = per.get(cls, 0) + 1
    print(f"[normalize] → {outp}")
    print(f"  по источникам: {counts}")
    print(f"  по классам:    {dict(sorted(per.items()))}")
    print(f"  всего строк:   {sum(counts.values())}")


if __name__ == "__main__":
    main()
