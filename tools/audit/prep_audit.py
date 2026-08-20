#!/usr/bin/env python3
"""Подготовка корпуса к Opus-аудиту (smart): фильтр drop-list generic-шума + дедуп vs held-out
(репо-уровень + код) + дедуп внутри + нарезка по классам на батчи по 15 → манифест для workflow.

Вход: corpus.jsonl (экспорт harvest_seeds: {id,code,cls,repo,path,line}) — делает prep_audit.sh.
Выход: data/audit/full/<cls>__<n>.jsonl + data/audit/manifest.json ([{file,cls}]).
Запуск: python tools/audit/prep_audit.py <corpus.jsonl>
"""
import json, sys, os, re, hashlib, glob, collections

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT_DIR = os.path.join(ROOT, "data", "audit", "full")
MANIFEST = os.path.join(ROOT, "data", "audit", "manifest.json")
BATCH = 15

# Классы 100%-шума (пилот) — НЕ судим, дропаем оптом (экономия токенов). Канон судим весь.
DROP_CLASSES = {
    "openai-missing-moderation", "mistral-missing-moderation", "gemini-missing-moderation",
    "gemini-no-error-handling", "mistral-no-error-handling", "mcp-tool-poisoning-generic",
    "hooks-unconditional-allow-generic", "mcp-unsanitized-return-python",
    "mcp-config-generic", "hooks-unconditional-allow",
}
HELDOUT_FILES = [
    "data/candidates/holdout_targets.jsonl", "data/bench/holdout.draft.jsonl",
    "data/bench/holdout_shaonly.draft.jsonl",
]


def norm_repo(v):
    if not v:
        return ""
    v = str(v)
    # harvest_clones АБСОЛЮТНЫЙ путь /.../harvest_clones/<owner__name>/sub → owner__name
    if "harvest_clones/" in v:
        v = v.split("harvest_clones/")[-1].split("/")[0]
    v = v.lower().replace("https://github.com/", "").replace("git@github.com:", "")
    v = v.replace(".git", "").strip("/ ")
    v = v.replace("__", "/")  # owner__name → owner/name
    m = re.match(r"([^/]+/[^/]+)", v)
    return m.group(1) if m else v


def norm_code(c):
    return hashlib.sha1(re.sub(r"\s+", "", (c or "")).encode("utf-8", "ignore")).hexdigest()


def load_heldout():
    repos, codes = set(), set()
    for rel in HELDOUT_FILES:
        p = os.path.join(ROOT, rel)
        if not os.path.exists(p):
            continue
        for line in open(p, encoding="utf-8"):
            try:
                d = json.loads(line)
            except Exception:
                continue
            for k in ("repo", "full_name", "clone_url", "url"):
                if d.get(k):
                    repos.add(norm_repo(d[k]))
            if d.get("code"):
                codes.add(norm_code(d["code"]))
    repos.discard("")
    return repos, codes


def main():
    if len(sys.argv) < 2:
        print("usage: prep_audit.py <corpus.jsonl>"); sys.exit(1)
    corpus = sys.argv[1]
    ho_repos, ho_codes = load_heldout()
    print(f"held-out: {len(ho_repos)} репо, {len(ho_codes)} код-хэшей")

    seen_code = set()
    by_cls = collections.defaultdict(list)
    stat = collections.Counter()
    for line in open(corpus, encoding="utf-8"):
        try:
            d = json.loads(line)
        except Exception:
            continue
        cls = d.get("cls", "?")
        if cls in DROP_CLASSES:
            stat["drop_class"] += 1; continue
        repo = norm_repo(d.get("repo") or d.get("path") or "")
        if repo and repo in ho_repos:
            stat["drop_heldout_repo"] += 1; continue
        ch = norm_code(d.get("code"))
        if ch in ho_codes:
            stat["drop_heldout_code"] += 1; continue
        if ch in seen_code:
            stat["drop_dup"] += 1; continue
        seen_code.add(ch)
        by_cls[cls].append(d)
        stat["keep"] += 1

    # нарезка + манифест
    os.makedirs(OUT_DIR, exist_ok=True)
    for old in glob.glob(os.path.join(OUT_DIR, "*.jsonl")):
        os.remove(old)
    manifest = []
    for cls, rows in sorted(by_cls.items()):
        for i in range(0, len(rows), BATCH):
            n = i // BATCH
            fn = os.path.join(OUT_DIR, f"{cls}__{n}.jsonl")
            with open(fn, "w", encoding="utf-8") as f:
                for r in rows[i:i + BATCH]:
                    f.write(json.dumps({"id": r.get("id"), "cls": cls, "path": r.get("path"),
                                        "line": r.get("line"), "code": (r.get("code") or "")[:2500]},
                                       ensure_ascii=False) + "\n")
            manifest.append({"file": fn.replace("\\", "/"), "cls": cls})
    json.dump(manifest, open(MANIFEST, "w", encoding="utf-8"), ensure_ascii=False, indent=0)

    print("=== prep статистика ===")
    for k, v in stat.most_common():
        print(f"  {k}: {v}")
    print(f"классов к аудиту: {len(by_cls)} | батчей: {len(manifest)} | манифест: {MANIFEST}")
    print("по классам:")
    for cls, rows in sorted(by_cls.items(), key=lambda x: -len(x[1])):
        print(f"  {len(rows):4d}  {cls}")


if __name__ == "__main__":
    main()
