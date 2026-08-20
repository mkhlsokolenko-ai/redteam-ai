#!/usr/bin/env python3
"""Провенанс-скаут: CodeQL security query-tests → позитивы (ground-truth sink-локации из .expected).
.expected = dataflow-выхлоп; #select-строки (не 'provenance'/'semmle.label') содержат sink file:line.
Извлекаем окно кода вокруг sink'а = позитивный пример. Диверсити для a3/a5/d2 + path-traversal.

Выход: data/provenance/codeql_seeds.jsonl {code, cls, label(pos), source, cwe, lang, path}.
Запуск: python tools/provenance/scout_codeql.py
"""
import os, re, json, glob, collections, sys
try: sys.stdout.reconfigure(encoding="utf-8")
except Exception: pass

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REPO = os.path.join(ROOT, "data", "provenance", "codeql")
OUT = os.path.join(ROOT, "data", "provenance", "codeql_seeds.jsonl")

CWE_MAP = {
    "089": "a3_sqli",
    "078": "a5_cmdi",
    "094": "a5_cmdi",
    "116": "a5_cmdi",
    "918": "d2_ssrf",
    "022": "path_traversal",   # КАНДИДАТ-класс (не в таксономии — решение юзера)
}
SRC_EXT = {".py", ".js", ".ts", ".java", ".go", ".rb", ".jsx", ".tsx"}
LOC = re.compile(r"\|\s*([\w./\-]+):(\d+):\d+:\d+:\d+\s*\|")
WIN_B, WIN_A = 12, 4


def sink_lines(expected_path):
    """(source_filename, line) для каждого #select-результата (sink)."""
    out = []
    try:
        for row in open(expected_path, encoding="utf-8", errors="ignore"):
            if "provenance" in row or "semmle.label" in row:
                continue
            m = LOC.search(row)
            if not m:
                continue
            fn, ln = m.group(1), int(m.group(2))
            if os.path.splitext(fn)[1] in SRC_EXT:
                out.append((fn, ln))
    except Exception:
        pass
    return out


def main():
    if not os.path.isdir(REPO):
        print("нет codeql — git clone сначала"); return
    seeds = []
    stat = collections.Counter()
    for expected in glob.glob(os.path.join(REPO, "**", "*.expected"), recursive=True):
        # CWE из пути
        mcwe = re.search(r"CWE-0*(\d+)", expected)
        if not mcwe:
            continue
        key = mcwe.group(1).zfill(3)
        if key not in CWE_MAP:
            continue
        cls = CWE_MAP[key]
        tdir = os.path.dirname(expected)
        lang = next((p for p in expected.replace("\\", "/").split("/") if p in
                     ("python", "javascript", "java", "go", "ruby")), "?")
        for fn, ln in sink_lines(expected):
            src = os.path.join(tdir, fn)
            if not os.path.exists(src):
                # иногда файл в поддире рядом
                cand = glob.glob(os.path.join(tdir, "**", os.path.basename(fn)), recursive=True)
                if not cand:
                    continue
                src = cand[0]
            try:
                lines = open(src, encoding="utf-8", errors="ignore").read().splitlines()
            except Exception:
                continue
            i = ln - 1
            a, b = max(0, i - WIN_B), min(len(lines), i + WIN_A + 1)
            snippet = "\n".join(lines[a:b])
            if len(snippet.strip()) < 30:
                continue
            seeds.append({"code": snippet[:2500], "cls": cls, "label": "pos",
                          "source": "provenance-codeql", "cwe": "CWE-" + key, "lang": lang,
                          "path": os.path.relpath(src, REPO).replace("\\", "/") + f":{ln}"})
            stat[cls] += 1

    # дедуп по коду
    seen = set(); uniq = []
    for s in seeds:
        h = s["code"].strip()
        if h in seen: continue
        seen.add(h); uniq.append(s)
    with open(OUT, "w", encoding="utf-8") as f:
        for s in uniq:
            f.write(json.dumps(s, ensure_ascii=False) + "\n")
    print(f"=== провенанс CodeQL: {len(uniq)} pos-сидов (из {len(seeds)} до дедупа) → {OUT} ===")
    for cls, n in stat.most_common():
        print(f"  {cls:18s} {n}")


if __name__ == "__main__":
    main()
