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


EXT_LANG = {".tf": "terraform", ".json": "json", ".yaml": "yaml", ".yml": "yaml"}
# облачные IaC-платформы kics, отображаемые на c3_cloud_misconfig
KICS_PLATFORMS = ["terraform", "cloudFormation", "azureResourceManager", "googleDeploymentManager"]


def _stride_sample(items, cap):
    """Детерминированный прореживающий сэмпл (без random): равномерно cap штук."""
    items = sorted(items)
    if cap <= 0 or len(items) <= cap:
        return items
    step = len(items) / cap
    return [items[int(i * step)] for i in range(cap)]


def do_kics(src: Path, o, cap_pos: int, cap_neg: int) -> int:
    """Из kics assets/queries: по 1 positive + 1 negative на query (test/), c3_cloud_misconfig."""
    root = src / "kics" / "assets" / "queries"
    pos_files, neg_files = [], []
    for plat in KICS_PLATFORMS:
        pdir = root / plat
        if not pdir.exists():
            continue
        for test in pdir.rglob("test"):
            if not test.is_dir():
                continue
            def first(kind):
                cands = [p for p in test.iterdir()
                         if p.is_file() and p.name.startswith(kind)
                         and "expected" not in p.name and "result" not in p.name
                         and p.suffix in EXT_LANG]
                return sorted(cands)[0] if cands else None
            fp, fn = first("positive"), first("negative")
            if fp:
                pos_files.append(fp)
            if fn:
                neg_files.append(fn)
    n = 0
    for f, is_pos in ([(x, True) for x in _stride_sample(pos_files, cap_pos)] +
                      [(x, False) for x in _stride_sample(neg_files, cap_neg)]):
        code = f.read_text(encoding="utf-8", errors="ignore")
        if not code.strip():
            continue
        ref = str(f.relative_to(root)).replace("\\", "/")
        emit(o, {
            "code": code, "file_path": f.name, "language": EXT_LANG.get(f.suffix, "text"),
            "classes": ["c3_cloud_misconfig"] if is_pos else [],
            "label": "positive" if is_pos else "negative",
            "label_source": "curated-kics", "provenance_ref": ref, "cwe": "1032",
        })
        n += 1
    return n


def do_terragoat(src: Path, o, cap: int) -> int:
    """terragoat: намеренно уязвимый Terraform (все ресурс-файлы = позитивы c3). Без негативов."""
    root = src / "terragoat" / "terraform"
    skip = {"variables.tf", "provider.tf", "providers.tf", "outputs.tf", "versions.tf", "backend.tf"}
    files = [p for p in root.rglob("*.tf") if p.name not in skip]
    n = 0
    for f in _stride_sample(files, cap):
        code = f.read_text(encoding="utf-8", errors="ignore")
        if not code.strip() or "resource" not in code:
            continue
        ref = str(f.relative_to(root.parent)).replace("\\", "/")
        emit(o, {
            "code": code, "file_path": f.name, "language": "terraform",
            "classes": ["c3_cloud_misconfig"], "label": "positive",
            "label_source": "curated-terragoat", "provenance_ref": ref, "cwe": "1032",
        })
        n += 1
    return n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default="data/bench/provenance/sources")
    ap.add_argument("--out", default="data/bench/provenance/normalized/classic_static.jsonl")
    ap.add_argument("--c3-cap-pos", type=int, default=200)
    ap.add_argument("--c3-cap-neg", type=int, default=200)
    ap.add_argument("--terragoat-cap", type=int, default=30)
    args = ap.parse_args()
    src = Path(args.src)
    outp = Path(args.out)
    outp.parent.mkdir(parents=True, exist_ok=True)

    counts = {}
    with open(outp, "w", encoding="utf-8") as o:
        counts["securityeval"] = do_securityeval(src, o)
        counts["benchmarkjava"] = do_benchmarkjava(src, o)
        counts["kics"] = do_kics(src, o, args.c3_cap_pos, args.c3_cap_neg)
        counts["terragoat"] = do_terragoat(src, o, args.terragoat_cap)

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
