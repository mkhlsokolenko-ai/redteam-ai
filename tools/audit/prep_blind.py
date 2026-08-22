#!/usr/bin/env python3
"""Prep свежих слепых-зон кандидатов к Opus-судье: фильтр классов + дедуп vs уже-сужёное
(wildclean_idmap по cls/repo/path) + дедуп внутри → батчи по 15 + idmap (id→{cls,repo,path,code}).
Запуск: python tools/audit/prep_blind.py <cls1,cls2,...> [cap_per_cls]
Выход: data/audit/blindzones/<cls>__<n>.jsonl + data/audit/blindzones_idmap.json + печать COUNTS.
"""
import json, sys, os, re, hashlib, glob, collections

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CAND = os.environ.get("CAND_FILE") or os.path.join(ROOT, "data", "bench", "wild_moat_candidates.jsonl")
OUT_DIR = os.path.join(ROOT, "data", "audit", "blindzones")
IDMAP = os.path.join(ROOT, "data", "audit", "blindzones_idmap.json")
BATCH = 15


def norm_code(c):
    return hashlib.sha1(re.sub(r"\s+", "", (c or "")).encode("utf-8", "ignore")).hexdigest()


def main():
    classes = set(sys.argv[1].split(",")) if len(sys.argv) > 1 else set()
    cap = int(sys.argv[2]) if len(sys.argv) > 2 else 90
    # уже-сужёное: (cls,repo,path) из прошлого прогона — не дублируем Opus-спенд
    judged = set()
    p = os.path.join(ROOT, "data", "audit", "wildclean_idmap.json")
    if os.path.exists(p):
        for v in json.load(open(p, encoding="utf-8")).values():
            judged.add((v.get("cls"), v.get("repo"), v.get("path")))
    print(f"уже сужёно (cls/repo/path): {len(judged)}")

    seen_code = set()
    by_cls = collections.defaultdict(list)
    skip = collections.Counter()
    for line in open(CAND, encoding="utf-8"):
        try:
            d = json.loads(line)
        except Exception:
            continue
        cls = d.get("cls")
        if classes and cls not in classes:
            continue
        key = (cls, d.get("repo"), d.get("path"))
        if key in judged:
            skip["already_judged"] += 1; continue
        ch = norm_code(d.get("code"))
        if ch in seen_code:
            skip["dup_code"] += 1; continue
        seen_code.add(ch)
        if len(by_cls[cls]) >= cap:
            skip["over_cap"] += 1; continue
        by_cls[cls].append(d)

    os.makedirs(OUT_DIR, exist_ok=True)
    for old in glob.glob(os.path.join(OUT_DIR, "*.jsonl")):
        os.remove(old)
    idmap = {}
    counts = {}
    gid = 0
    for cls, rows in sorted(by_cls.items()):
        nb = 0
        for i in range(0, len(rows), BATCH):
            fn = os.path.join(OUT_DIR, f"{cls}__{nb}.jsonl")
            with open(fn, "w", encoding="utf-8") as f:
                for r in rows[i:i + BATCH]:
                    idmap[gid] = {"cls": cls, "repo": r.get("repo"), "path": r.get("path"),
                                  "url": r.get("url"), "code": (r.get("code") or "")[:2500]}
                    f.write(json.dumps({"id": gid, "cls": cls, "path": r.get("path"),
                                        "line": None, "code": (r.get("code") or "")[:2500]},
                                       ensure_ascii=False) + "\n")
                    gid += 1
            nb += 1
        counts[cls] = nb
    json.dump(idmap, open(IDMAP, "w", encoding="utf-8"), ensure_ascii=False)
    print("skip:", dict(skip))
    print("COUNTS =", json.dumps(counts))
    print(f"батчей: {sum(counts.values())} | сидов: {gid} | idmap: {IDMAP}")
    for cls, rows in sorted(by_cls.items(), key=lambda x: -len(x[1])):
        print(f"  {len(rows):4d}  {cls}")


if __name__ == "__main__":
    main()
