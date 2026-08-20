#!/usr/bin/env python3
"""Провенанс-скаут: Checkov terraform тест-фикстуры → c3_cloud_misconfig (ground-truth).
Ресурсы помечены именем: "pass"/"ok"/"secure"=негатив, "fail"/"bad"/"insecure"=позитив.
Фильтр c3-релевантных чеков (public/encrypt/network-exposure) по имени CheckName.

Выход: data/provenance/checkov_seeds.jsonl {code, cls, label, source, rule, path}.
Запуск: python tools/provenance/scout_checkov.py
"""
import os, re, json, glob, collections, sys
try: sys.stdout.reconfigure(encoding="utf-8")
except Exception: pass

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REPO = os.path.join(ROOT, "data", "provenance", "checkov")
TDIR = os.path.join(REPO, "tests", "terraform", "checks", "resource")
OUT = os.path.join(ROOT, "data", "provenance", "checkov_seeds.jsonl")

# c3 = облачный мисконфиг: публичный доступ / сеть / шифрование / anonymous. Фильтр по имени чека.
C3_KW = re.compile(r"(public|unrestrict|ingress|anonymous|\bacl\b|encrypt|\bkms\b|\bcmk\b|\bssl\b|\btls\b|"
                   r"exposed|allusers|wildcard|blockpublic|publicaccess|publicip|httpsonly|sslenforce|"
                   r"privatecluster|no_?public|open_?access|0000|internet|egress)", re.I)
POS = re.compile(r"^(fail|bad|insecure|unsecure|violat|noncompliant)", re.I)
NEG = re.compile(r"^(pass|ok|secure|good|valid|compliant|enabled)", re.I)


def resource_blocks(text):
    out = []
    for m in re.finditer(r'resource\s+"([^"]+)"\s+"([^"]+)"\s*\{', text):
        i = text.index("{", m.start()); depth = 0; j = i
        while j < len(text):
            if text[j] == "{": depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0: break
            j += 1
        out.append((m.group(2), text[m.start():j + 1]))
    return out


def label_of(name):
    if POS.search(name): return "pos"
    if NEG.search(name): return "neg"
    return None


def main():
    if not os.path.isdir(TDIR):
        print("нет checkov/tests/terraform — git clone сначала"); return
    seeds = []
    stat = collections.Counter()
    dirs = [d for d in glob.glob(os.path.join(TDIR, "*", "example_*")) if os.path.isdir(d)]
    for d in dirs:
        check = os.path.basename(d).replace("example_", "")
        if not C3_KW.search(check):
            continue
        for tf in glob.glob(os.path.join(d, "**", "*.tf"), recursive=True):
            try:
                text = open(tf, encoding="utf-8", errors="ignore").read()
            except Exception:
                continue
            for name, block in resource_blocks(text):
                lab = label_of(name)
                if not lab or len(block.strip()) < 40:
                    continue
                seeds.append({"code": block[:2500], "cls": "c3_cloud_misconfig", "label": lab,
                              "source": "provenance-checkov", "rule": check,
                              "path": os.path.relpath(tf, REPO).replace("\\", "/")})
                stat[lab] += 1

    # дедуп по коду
    seen = set(); uniq = []
    for s in seeds:
        h = s["code"].strip()
        if h in seen: continue
        seen.add(h); uniq.append(s)
    with open(OUT, "w", encoding="utf-8") as f:
        for s in uniq:
            f.write(json.dumps(s, ensure_ascii=False) + "\n")
    print(f"=== провенанс Checkov: {len(uniq)} c3-сидов (из {len(seeds)} до дедупа) → {OUT} ===")
    print(f"  pos(misconfig): {stat['pos']}  neg(secure): {stat['neg']}  чеков-матчей: "
          f"{len(set(s['rule'] for s in uniq))}")


if __name__ == "__main__":
    main()
