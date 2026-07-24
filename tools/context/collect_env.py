#!/usr/bin/env python3
"""
Red Team AI — K1: Контекст-слой (сборщик окружения находки).

По хиту Гончей {repo, file_path} подтягивает ОКРУЖЕНИЕ файла из репо (через `gh api`),
чтобы Стратег судил связку «поверхность + окружение», а не сырой файл. Убивает cross-file FP
(доказано C5-спот-чеком §0.5: Стратег штампует «защиты нет», не видя robots/auth-middleware
в соседних файлах).

Извлекает:
  - robots/noindex     : robots.txt|ts, X-Robots-Tag, metadata.robots в файле и сиблингах
  - auth-middleware    : middleware.ts|js, _middleware, guard/withAuth/requireAuth в маршруте
  - route_siblings     : соседние page/route/layout/loader/action в той же папке
  - is_server_route    : есть ли серверный роут-сиблинг (route.ts / +server / *.server.*)
  - imports (1-hop)    : импорты целевого файла, разрешённые в пути репо

Источник: GitHub через `gh api` (gh должен быть авторизован). Дерево репо кэшируется.

Вход:  --findings data/ab_test/c5_triage.json  (rows: repo,file_path) | --repo X --file Y
Выход: --out data/ab_test/c5_context.json  { "<repo>::<file_path>": {env...} }
Запуск: py tools/context/collect_env.py --findings data/ab_test/c5_triage.json --limit 22 --vuln-only
"""
from __future__ import annotations
import argparse
import base64
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CACHE_DIR = ROOT / "data" / "context_cache"
CACHE_DIR.mkdir(parents=True, exist_ok=True)

# сигнатуры окружения
ROBOTS_FILES = re.compile(r"(^|/)(robots\.(txt|ts|tsx|js))$|next-sitemap", re.I)
NOINDEX_RX = re.compile(r"noindex|x-robots-tag|robots:\s*['\"]?noindex|meta.*robots", re.I)
MIDDLEWARE_FILES = re.compile(r"(^|/)(middleware\.(ts|js|tsx)|_middleware\.(ts|js))$", re.I)
GUARD_RX = re.compile(r"withAuth|requireAuth|getServerSession|auth\(\)|isAuthenticated|"
                      r"redirect\(.*(login|signin)|unauthorized|ensureUser|protect", re.I)
ROUTE_SIBLING_RX = re.compile(r"(^|/)(page|route|layout|loader|action|\+page|\+server)"
                              r"\.(ts|tsx|js|jsx|svelte)$", re.I)
SERVER_ROUTE_RX = re.compile(r"(route\.(ts|js)|\+server\.(ts|js)|\.server\.(ts|js|tsx)|"
                             r"pages/api/|app/api/)", re.I)
IMPORT_RX = re.compile(r"""import\s+(?:.+?\s+from\s+)?['"]([^'"]+)['"]|require\(['"]([^'"]+)['"]\)""")


def gh(args: list[str]) -> str | None:
    """Вызов gh api; None при ошибке (404/rate/нет доступа)."""
    try:
        r = subprocess.run(["gh", *args], capture_output=True, text=True, timeout=60,
                           encoding="utf-8")
        if r.returncode != 0:
            return None
        return r.stdout
    except Exception:
        return None


def repo_tree(repo: str) -> list[str]:
    """Список путей репо (recursive). Кэш на диск."""
    cache = CACHE_DIR / (repo.replace("/", "__") + ".tree.json")
    if cache.exists():
        return json.loads(cache.read_text(encoding="utf-8"))
    meta = gh(["api", f"repos/{repo}", "--jq", ".default_branch"])
    branch = (meta or "").strip() or "main"
    out = gh(["api", f"repos/{repo}/git/trees/{branch}?recursive=1",
              "--jq", ".tree[] | select(.type==\"blob\") | .path"])
    paths = [p for p in (out or "").splitlines() if p]
    cache.write_text(json.dumps(paths, ensure_ascii=False), encoding="utf-8")
    return paths


def fetch(repo: str, path: str) -> str | None:
    """Содержимое файла (raw). Кэш на диск."""
    cache = CACHE_DIR / (repo.replace("/", "__") + "__" + path.replace("/", "_") + ".blob")
    if cache.exists():
        return cache.read_text(encoding="utf-8", errors="replace")
    out = gh(["api", f"repos/{repo}/contents/{path}", "--jq", ".content"])
    if not out:
        return None
    try:
        txt = base64.b64decode(out).decode("utf-8", "replace")
    except Exception:
        return None
    cache.write_text(txt, encoding="utf-8")
    return txt


def collect(repo: str, file_path: str) -> dict:
    tree = repo_tree(repo)
    d = file_path.rsplit("/", 1)[0] if "/" in file_path else ""

    # 1) robots / noindex
    robots = [p for p in tree if ROBOTS_FILES.search(p)]
    noindex_files = []
    for p in [file_path] + robots:
        c = fetch(repo, p)
        if c and NOINDEX_RX.search(c):
            noindex_files.append(p)

    # 2) auth-middleware (root/src + вверх по дереву маршрута)
    mw = [p for p in tree if MIDDLEWARE_FILES.search(p)]
    guards = []
    tgt_code = fetch(repo, file_path) or ""
    if GUARD_RX.search(tgt_code):
        guards.append(file_path)
    for p in mw:
        c = fetch(repo, p)
        if c and GUARD_RX.search(c):
            guards.append(p)

    # 3) route-сиблинги в той же папке
    siblings = [p for p in tree
                if (p.rsplit("/", 1)[0] if "/" in p else "") == d
                and p != file_path and ROUTE_SIBLING_RX.search(p)]

    # 4) серверный роут-сиблинг?
    is_server = bool(SERVER_ROUTE_RX.search(file_path)) or \
        any(SERVER_ROUTE_RX.search(p) for p in siblings)

    # 5) 1-hop импорты, разрешённые в пути репо
    imports = []
    for m in IMPORT_RX.finditer(tgt_code):
        spec = m.group(1) or m.group(2)
        if spec and (spec.startswith(".") or spec.startswith("@/") or spec.startswith("~/")):
            imports.append(spec)

    return {
        "repo": repo,
        "file_path": file_path,
        "env": {
            "robots_files": robots,
            "noindex_in_scope": noindex_files,
            "middleware_files": mw,
            "auth_guards": guards,
            "route_siblings": siblings,
            "is_server_route": is_server,
            "local_imports": sorted(set(imports)),
        },
        "context_summary": _summary(robots, noindex_files, mw, guards, siblings, is_server),
    }


def _summary(robots, noindex, mw, guards, siblings, is_server) -> str:
    parts = []
    parts.append("noindex/robots: " + ("ЕСТЬ (" + ", ".join(noindex or robots) + ")"
                                        if (noindex or robots) else "НЕ найдено"))
    parts.append("auth/guard: " + ("ЕСТЬ (" + ", ".join(guards) + ")" if guards else "НЕ найдено"))
    parts.append(f"middleware: {len(mw)}")
    parts.append(f"route-сиблинги: {len(siblings)}")
    parts.append("серверный роут: " + ("да" if is_server else "нет"))
    return " | ".join(parts)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--findings", help="JSON с rows[{repo,file_path}]")
    ap.add_argument("--repo")
    ap.add_argument("--file")
    ap.add_argument("--out", default=str(ROOT / "data" / "ab_test" / "c5_context.json"))
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--vuln-only", action="store_true",
                    help="только строки с vuln=true (спорные для K1)")
    args = ap.parse_args()

    if args.repo and args.file:
        print(json.dumps(collect(args.repo, args.file), ensure_ascii=False, indent=2))
        return

    if not args.findings:
        ap.error("нужен --findings ИЛИ --repo+--file")

    data = json.load(open(args.findings, encoding="utf-8"))
    rows = data["rows"] if isinstance(data, dict) and "rows" in data else data
    if args.vuln_only:
        rows = [r for r in rows if r.get("vuln")]
    if args.limit:
        rows = rows[:args.limit]

    out = {}
    for i, r in enumerate(rows, 1):
        repo, fp = r["repo"], r["file_path"]
        key = f"{repo}::{fp}"
        try:
            ctx = collect(repo, fp)
        except Exception as e:
            ctx = {"repo": repo, "file_path": fp, "error": str(e)}
        out[key] = ctx
        s = ctx.get("context_summary", ctx.get("error", ""))
        print(f"[{i}/{len(rows)}] {repo} :: {fp}\n    {s}", flush=True)

    Path(args.out).write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n-> {args.out}  ({len(out)} находок)")


if __name__ == "__main__":
    main()
