#!/usr/bin/env python3
"""Провенанс-скаут: тест-сьюты Semgrep-правил → размеченные сиды (ruleid=позитив, ok=негатив).
Метки ground-truth (курированы мейнтейнерами Semgrep) → почти-чистые кандидаты БЕЗ скрапа/Opus.
Консервативный CWE→класс маппинг (только однозначные; XSS/deserialize НЕ мешаем с AI-native).

Выход: data/provenance/semgrep_seeds.jsonl {code, cls, label(pos|neg), source, rule_id, cwe, lang, path}.
Запуск: python tools/provenance/scout_semgrep.py
"""
import os, re, json, glob, collections, sys

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REPO = os.path.join(ROOT, "data", "provenance", "semgrep-rules")
OUT = os.path.join(ROOT, "data", "provenance", "semgrep_seeds.jsonl")

# Консервативный маппинг: только однозначные CWE наших голодных классик-классов.
CWE_MAP = {
    "CWE-89": "a3_sqli",
    "CWE-78": "a5_cmdi",   # OS command injection
    "CWE-94": "a5_cmdi",   # code injection
    "CWE-95": "a5_cmdi",   # eval injection
    "CWE-918": "d2_ssrf",
    # access-control (мизер в SAST — семантично; всё, что есть, выжимаем):
    "CWE-639": "b2_idor",           # IDOR
    "CWE-862": "b2c_route_no_auth",  # missing authorization
    "CWE-863": "b2c_route_no_auth",  # incorrect authorization
    "CWE-306": "b2c_route_no_auth",  # missing auth for critical function
}
EXTS = [".py", ".js", ".ts", ".java", ".go", ".php", ".rb", ".cs", ".tsx", ".jsx", ".scala"]
ANNO = re.compile(r"(?:#|//|<!--|/\*)\s*\b(ruleid|ok)\b\s*:", re.I)
WIN_BEFORE, WIN_AFTER = 14, 5


def rule_cwe(yaml_path):
    try:
        txt = open(yaml_path, encoding="utf-8", errors="ignore").read()
    except Exception:
        return None
    for m in re.findall(r"CWE-\d+", txt):
        if m in CWE_MAP:
            return m
    return None


def test_file_for(yaml_path):
    base = yaml_path[:-5]  # strip .yaml
    for e in EXTS:
        if os.path.exists(base + e):
            return base + e, e
    return None, None


def extract(test_path, ext, cls, rule_id, cwe):
    try:
        lines = open(test_path, encoding="utf-8", errors="ignore").read().splitlines()
    except Exception:
        return []
    header = "\n".join(lines[:6])  # импорты/setup для контекста
    seeds = []
    for i, ln in enumerate(lines):
        m = ANNO.search(ln)
        if not m:
            continue
        label = "pos" if m.group(1).lower() == "ruleid" else "neg"
        a, b = max(0, i - WIN_BEFORE), min(len(lines), i + WIN_AFTER + 1)
        snippet = "\n".join(lines[a:b])
        if len(snippet.strip()) < 30:
            continue
        code = snippet if header in snippet else header + "\n...\n" + snippet
        seeds.append({"code": code[:2500], "cls": cls, "label": label,
                      "source": "provenance-semgrep", "rule_id": rule_id,
                      "cwe": cwe, "lang": ext.lstrip("."),
                      "path": os.path.relpath(test_path, REPO).replace("\\", "/")})
    return seeds


def main():
    if not os.path.isdir(REPO):
        print("нет semgrep-rules — git clone сначала"); return
    all_seeds = []
    stat = collections.Counter()
    rules_hit = 0
    for yaml_path in glob.glob(os.path.join(REPO, "**", "*.yaml"), recursive=True):
        cwe = rule_cwe(yaml_path)
        if not cwe:
            continue
        cls = CWE_MAP[cwe]
        test_path, ext = test_file_for(yaml_path)
        if not test_path:
            continue
        rule_id = os.path.basename(yaml_path)[:-5]
        seeds = extract(test_path, ext, cls, rule_id, cwe)
        if seeds:
            rules_hit += 1
            all_seeds.extend(seeds)
            for s in seeds:
                stat[(cls, s["label"])] += 1

    with open(OUT, "w", encoding="utf-8") as f:
        for s in all_seeds:
            f.write(json.dumps(s, ensure_ascii=False) + "\n")

    print(f"=== провенанс Semgrep: {len(all_seeds)} сидов из {rules_hit} правил → {OUT} ===")
    byc = collections.defaultdict(lambda: [0, 0])
    for (cls, lab), n in stat.items():
        byc[cls][0 if lab == "pos" else 1] += n
    print(f"{'класс':22s} {'pos':>5s} {'neg':>5s}")
    for cls, (p, n) in sorted(byc.items(), key=lambda x: -(x[1][0] + x[1][1])):
        print(f"{cls:22s} {p:5d} {n:5d}")


if __name__ == "__main__":
    main()
