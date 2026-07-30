#!/usr/bin/env python3
"""
Red Team AI — скрапер репозиториев-кандидатов.

Реализует этап Scrape + Normalize из docs/Red-Team-AI_Data-Sourcing-Strategy.md §5:
  shallow clone (--depth 1 --filter=blob:none) -> отбор релевантных файлов
  -> редакция живых секретов (§7) -> дедуп по content hash -> метаданные -> JSONL.

ВАЖНО (§7, легал/этика): найденные значения ключей = боевые утечки.
Значение НЕ сохраняется в сыром виде — заменяется на [REDACTED:<type>:<sha8>].
При этом ФАКТ утечки сохраняется (тип + строка + хеш) — это и есть сигнал уязвимости.

Вход:  data/candidates/candidates-scored.csv
Выход (в git не коммитятся, см. .gitignore -> data/scraped/):
  data/scraped/files.jsonl     — по одной записи на отобранный файл (контент редактирован)
  data/scraped/manifest.jsonl  — по одной записи на репозиторий (статус, счётчики)

Запуск:
  py tools/scraping/scrape_repos.py --limit 40
  py tools/scraping/scrape_repos.py --verdicts TARGET --limit 10
  py tools/scraping/scrape_repos.py --keep-clones        # не удалять клоны
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CAND_CSV = ROOT / "data" / "candidates" / "candidates-scored.csv"
OUT_DIR = ROOT / "data" / "scraped"
OUT_DIR.mkdir(parents=True, exist_ok=True)

# ---------------------------------------------------------------------------
# Правила отбора файлов (§5).
# ---------------------------------------------------------------------------
INCLUDE_EXT = {
    ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".sql",
    ".prisma", ".svelte", ".vue", ".astro", ".env",
}
INCLUDE_NAMES = {
    "package.json", ".env", ".env.example", ".env.local", ".env.development",
    ".env.production", "vite.config.ts", "vite.config.js", "next.config.js",
    "next.config.mjs", "next.config.ts", "firebase.json", ".firebaserc",
    "config.toml",  # supabase/config.toml
    # Firebase security rules (конфиг вне репо, класс B4).
    "firestore.rules", "storage.rules", "database.rules.json", "realtime.rules.json",
}
INCLUDE_PATH_RE = re.compile(r"supabase/(migrations|.*\.sql)|prisma/schema|\.rules$", re.I)
EXCLUDE_DIRS = {
    "node_modules", ".next", "dist", "build", ".git", "vendor", ".venv", "venv",
    "coverage", "out", ".turbo", ".cache", "__pycache__", ".vercel", "public",
    "assets", "static",
}
MAX_FILE_BYTES = 400_000  # отсекаем бандлы/дампы

LANG_BY_EXT = {
    ".ts": "typescript", ".tsx": "tsx", ".js": "javascript", ".jsx": "jsx",
    ".mjs": "javascript", ".cjs": "javascript", ".py": "python", ".sql": "sql",
    ".prisma": "prisma", ".svelte": "svelte", ".vue": "vue", ".astro": "astro",
    ".env": "dotenv", ".json": "json", ".rules": "firebase-rules",
}

# ---------------------------------------------------------------------------
# Редакция секретов (§7). Каждый паттерн: (тип, regex, группа-значение).
# ---------------------------------------------------------------------------
SECRET_PATTERNS = [
    # Полный блок BEGIN...END.
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), 0),
    # Fallback: обрезанный/без-END маркер (тест-фикстуры, split-ключи) — маскируем сам маркер.
    ("private-key-marker", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), 0),
    ("jwt-supabase", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"), 0),
    ("openai-key", re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b"), 0),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), 0),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), 0),
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), 0),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"), 0),
    ("stripe-key", re.compile(r"\b[rs]k_(live|test)_[A-Za-z0-9]{20,}\b"), 0),
    # Присваивания секрет-подобных ключей: apiKey: "....", password = '....'
    ("assigned-secret", re.compile(
        r"""(?ix)(api[_-]?key|secret|password|passwd|token|service[_-]?role[_-]?key|client[_-]?secret)"""
        r"""\s*[:=]\s*["']([^"'\s]{8,})["']"""), 2),
]


def sha8(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()[:8]


def redact(text: str) -> tuple[str, list[dict]]:
    """Возвращает (редактированный_текст, список_найденных_секретов)."""
    found: list[dict] = []

    def make_repl(stype: str, valgroup: int):
        def _repl(m: re.Match) -> str:
            val = m.group(valgroup) if valgroup else m.group(0)
            digest = sha8(val)
            line = text.count("\n", 0, m.start()) + 1
            found.append({"type": stype, "sha8": digest, "line": line})
            token = f"[REDACTED:{stype}:{digest}]"
            if valgroup:  # сохранить ключ-имя, заменить только значение
                return m.group(0).replace(val, token)
            return token
        return _repl

    for stype, rx, grp in SECRET_PATTERNS:
        text = rx.sub(make_repl(stype, grp), text)
    return text, found


def select_files(repo_dir: Path):
    for p in repo_dir.rglob("*"):
        if not p.is_file():
            continue
        if any(part in EXCLUDE_DIRS for part in p.parts):
            continue
        rel = p.relative_to(repo_dir).as_posix()
        name = p.name
        ext = p.suffix.lower()
        ok = (
            name in INCLUDE_NAMES
            or name.startswith(".env")
            or ext in INCLUDE_EXT
            or INCLUDE_PATH_RE.search(rel)
        )
        if not ok:
            continue
        try:
            if p.stat().st_size > MAX_FILE_BYTES or p.stat().st_size == 0:
                continue
        except OSError:
            continue
        yield p, rel, ext


def shallow_clone(url: str, dest: Path) -> bool:
    # --depth 1 без --filter=blob:none: мы читаем ВСЕ файлы, поэтому ленивая
    # подкачка блобов только вредит (пофайловые сетевые фетчи → зависания).
    cmd = ["git", "clone", "--depth", "1", "--single-branch",
           "--no-tags", "--quiet", url, str(dest)]
    res = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8")
    if res.returncode != 0:
        print(f"  ! clone failed: {res.stderr.strip()[:200]}", file=sys.stderr)
        return False
    return True


def load_candidates(csv_path: Path, verdicts: set[str], limit: int,
                    offset: int = 0) -> list[dict]:
    rows = list(csv.DictReader(csv_path.open(encoding="utf-8")))
    rows = [r for r in rows if r["verdict"] in verdicts]
    rows.sort(key=lambda r: -int(r["fit_score_/12"]))
    return rows[offset:offset + limit]   # offset — «нырнуть глубже» топ-N (добор новых уник)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=40)
    ap.add_argument("--offset", type=int, default=0,
                    help="пропустить N топ-кандидатов (нырнуть глубже уже скрапнутых)")
    ap.add_argument("--verdicts", default="TARGET,MARGINAL",
                    help="через запятую: TARGET,MARGINAL,WEAK")
    ap.add_argument("--candidates", default=str(CAND_CSV),
                    help="путь к CSV кандидатов (по умолчанию candidates-scored.csv)")
    ap.add_argument("--keep-clones", action="store_true")
    ap.add_argument("--label", default="",
                    help="суффикс выходных файлов (напр. firebase → files-firebase.jsonl)")
    args = ap.parse_args()

    # Нормализация: 'firebase' и '-firebase' → суффикс '-firebase' (без footgun argparse).
    label = args.label.lstrip("-")
    suffix = f"-{label}" if label else ""

    verdicts = {v.strip() for v in args.verdicts.split(",") if v.strip()}
    cands = load_candidates(Path(args.candidates), verdicts, args.limit, args.offset)
    print(f"Кандидатов к скрапингу: {len(cands)} "
          f"(verdicts={verdicts}, offset={args.offset}, limit={args.limit})")

    files_path = OUT_DIR / f"files{suffix}.jsonl"
    manifest_path = OUT_DIR / f"manifest{suffix}.jsonl"
    # Пишем во ВРЕМЕННЫЕ файлы и подменяем целевой шард лишь при непустом результате.
    # Иначе прогон с 0 репо (напр. сеть упала) ОБНУЛИЛ БЫ существующий непустой шард
    # (open("w") усекает при старте). Урок 2026-07-27: сетевой сбой стёр files-*fresh.
    files_tmp = files_path.with_suffix(".jsonl.tmp")
    manifest_tmp = manifest_path.with_suffix(".jsonl.tmp")
    clones_root = OUT_DIR / "_clones"
    clones_root.mkdir(exist_ok=True)

    seen_hashes: set[str] = set()  # глобальный дедуп по content hash
    total_files = total_kept = total_secrets = 0

    with files_tmp.open("w", encoding="utf-8") as ff, \
            manifest_tmp.open("w", encoding="utf-8") as mf:
        for i, c in enumerate(cands, 1):
            full = c["full_name"]
            print(f"[{i}/{len(cands)}] {full} (score {c['fit_score_/12']}, {c['verdict']})")
            work = Path(tempfile.mkdtemp(prefix="rt_", dir=clones_root)) \
                if not args.keep_clones else clones_root / full.replace("/", "__")
            if args.keep_clones and work.exists():
                shutil.rmtree(work, ignore_errors=True)

            ok = shallow_clone(c["html_url"] + ".git", work)
            man = {"repo": full, "cloned": ok, "verdict": c["verdict"],
                   "fit_score": c["fit_score_/12"], "stars": c["stars"],
                   "license": c["license"], "signal": c["signal"], "tier": c["tier"],
                   "stack": c["stack"], "files_selected": 0, "files_written": 0,
                   "secrets_redacted": 0}
            if not ok:
                mf.write(json.dumps(man, ensure_ascii=False) + "\n")
                continue

            repo_secrets = 0
            for p, rel, ext in select_files(work):
                man["files_selected"] += 1
                total_files += 1
                try:
                    raw = p.read_text(encoding="utf-8", errors="replace")
                except Exception:
                    continue
                content_hash = hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()
                if content_hash in seen_hashes:
                    continue  # дедуп boilerplate между репо
                seen_hashes.add(content_hash)

                red, secrets = redact(raw)
                repo_secrets += len(secrets)
                total_secrets += len(secrets)

                rec = {
                    "repo": full,
                    "stars": int(c["stars"]) if c["stars"].isdigit() else None,
                    "license": c["license"],
                    "vibe_signal": c["signal"],
                    "tier": c["tier"],
                    "stack": c["stack"],
                    "file_path": rel,
                    "language": LANG_BY_EXT.get(ext, "other"),
                    "extension": ext,
                    "size": len(raw),
                    "content_sha256": content_hash,
                    "secrets_found": secrets,          # тип+строка+хеш (без значения)
                    "content_redacted": red,           # секреты замаскированы
                }
                ff.write(json.dumps(rec, ensure_ascii=False) + "\n")
                man["files_written"] += 1
                total_kept += 1

            man["secrets_redacted"] = repo_secrets
            mf.write(json.dumps(man, ensure_ascii=False) + "\n")
            print(f"    files: {man['files_selected']} selected / "
                  f"{man['files_written']} written / {repo_secrets} secrets redacted")

            if not args.keep_clones:
                shutil.rmtree(work, ignore_errors=True)

    if not args.keep_clones:
        shutil.rmtree(clones_root, ignore_errors=True)

    # Подмена целевого шарда — только если реально что-то записано. Пустой результат
    # (0 файлов) НЕ трогает существующий шард: сохраняем прежний контент.
    if total_kept > 0:
        files_tmp.replace(files_path)
        manifest_tmp.replace(manifest_path)
    else:
        files_tmp.unlink(missing_ok=True)
        manifest_tmp.unlink(missing_ok=True)
        print(f"!! 0 файлов записано — ЦЕЛЕВОЙ ШАРД {files_path.name} НЕ ТРОНУТ "
              f"(прежний контент сохранён; вероятен сетевой сбой при клонировании).")

    print("\n== DONE ==")
    print(f"repos processed : {len(cands)}")
    print(f"files selected  : {total_files}")
    print(f"files written   : {total_kept} (после дедупа)")
    print(f"secrets redacted: {total_secrets}")
    print(f"files.jsonl     : {files_path}")
    print(f"manifest.jsonl  : {manifest_path}")


if __name__ == "__main__":
    main()
