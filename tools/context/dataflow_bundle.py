#!/usr/bin/env python3
"""
Red Team AI — K2 (ядро): cross-file data-flow bundle по графу импортов.

K1 даёт ОКРУЖЕНИЕ (robots/middleware). K2 идёт по ГРАФУ ИМПОРТОВ: разрешает 1-hop
локальные импорты целевого файла в реальные пути репо, подтягивает СОДЕРЖИМОЕ звеньев
потока данных (data-access / session-share / encryption / db / supabase) и собирает
«bundle» — целевой файл + модули, которые он вызывает. Стратег рассуждает о ПОТОКЕ
(доходят ли чувствительные данные до sink; есть ли крипто/auth в слое данных), а не
по одному файлу. Отвечает на вопрос K2: «доходит ли токен/ввод до рендера/URL/embedding».

Резолвит: относительные (`../lib/x`), алиасы `@/`, `~/`, `src/`. Фильтрует презентационные
импорты (ui/css/icons) — в bundle только звенья потока данных.

Использует k1.repo_tree / k1.fetch (кэш gh api).

API:  build_bundle(repo, file_path, max_modules=6) -> dict
CLI:  py tools/context/dataflow_bundle.py --repo X --file Y
"""
from __future__ import annotations
import argparse, json, re, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import collect_env as k1

EXTS = ["", ".ts", ".tsx", ".js", ".jsx", ".mjs",
        "/index.ts", "/index.tsx", "/index.js", "/index.jsx"]
ALIAS_ROOTS = ["", "src/", "app/", "src/app/", "lib/", "src/lib/"]

# звенья потока данных (включаем), презентационное (исключаем)
FLOW_RX = re.compile(r"data|store|api|db|supabase|firebase|prisma|drizzle|auth|session|"
                     r"share|encrypt|crypto|fetch|service|repositor|query|model|access|"
                     r"lib/|actions?|server|client", re.I)
SKIP_RX = re.compile(r"components/ui|/ui/|\.css|\.scss|icon|button|skeleton|badge|"
                     r"layout|logo|avatar|tooltip|dialog|modal(?!.*share)|textarea|input\b", re.I)


def resolve(spec: str, from_path: str, tree: set[str]) -> str | None:
    """Импорт-спецификатор -> реальный путь в дереве репо (или None)."""
    # относительный
    if spec.startswith("."):
        base = from_path.rsplit("/", 1)[0] if "/" in from_path else ""
        parts = (base + "/" + spec).split("/")
        stack: list[str] = []
        for p in parts:
            if p in ("", "."):
                continue
            if p == "..":
                if stack:
                    stack.pop()
            else:
                stack.append(p)
        cand = "/".join(stack)
        return _try_exts(cand, tree)
    # алиас @/ ~/  или голый (src-style)
    rest = spec
    for pre in ("@/", "~/", "@app/", "@lib/"):
        if spec.startswith(pre):
            rest = spec[len(pre):]
            break
    # монорепо: @/ маппится на пакетный корень рядом с файлом ->
    # пробуем предков директории целевого файла (сначала ближние/длинные), + '<предок>/src/'
    roots = list(ALIAS_ROOTS)
    d = from_path.rsplit("/", 1)[0] if "/" in from_path else ""
    anc = []
    while d:
        anc.append(d + "/")
        anc.append(d + "/src/")
        d = d.rsplit("/", 1)[0] if "/" in d else ""
    for root in anc + roots:
        hit = _try_exts(root + rest, tree)
        if hit:
            return hit
    return None


def _try_exts(cand: str, tree: set[str]) -> str | None:
    cand = cand.lstrip("/")
    for e in EXTS:
        if cand + e in tree:
            return cand + e
    return None


def build_bundle(repo: str, file_path: str, max_modules: int = 6) -> dict:
    tree = set(k1.repo_tree(repo))
    tgt = k1.fetch(repo, file_path) or ""
    imports = []
    for m in k1.IMPORT_RX.finditer(tgt):
        spec = m.group(1) or m.group(2)
        if spec and (spec.startswith(".") or spec.startswith("@/")
                     or spec.startswith("~/")):
            imports.append(spec)

    modules, resolved, unresolved = [], [], []
    for spec in dict.fromkeys(imports):
        if SKIP_RX.search(spec) or not FLOW_RX.search(spec):
            continue
        path = resolve(spec, file_path, tree)
        if not path:
            unresolved.append(spec)
            continue
        if any(m["path"] == path for m in modules):
            continue
        code = k1.fetch(repo, path)
        if code is None:
            unresolved.append(spec)
            continue
        modules.append({"import": spec, "path": path, "code": code})
        resolved.append(path)
        if len(modules) >= max_modules:
            break

    return {
        "repo": repo,
        "file_path": file_path,
        "target_code": tgt,
        "flow_modules": modules,          # звенья потока (path + code)
        "resolved": resolved,
        "unresolved": unresolved,
    }


def bundle_text(b: dict, per_mod: int = 2500) -> str:
    """Компактный текст bundle для Стратега."""
    out = [f"// ЦЕЛЕВОЙ ФАЙЛ: {b['repo']}:{b['file_path']}", b["target_code"][:5000]]
    for m in b["flow_modules"]:
        out.append(f"\n// ==== ЗВЕНО ПОТОКА (import '{m['import']}' -> {m['path']}) ====")
        out.append(m["code"][:per_mod])
    if b["unresolved"]:
        out.append("\n// неразрешённые импорты: " + ", ".join(b["unresolved"]))
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    ap.add_argument("--file", required=True)
    args = ap.parse_args()
    b = build_bundle(args.repo, args.file)
    print(f"target: {b['repo']}::{b['file_path']}")
    print(f"звеньев потока: {len(b['flow_modules'])}  resolved={b['resolved']}")
    print(f"неразрешено: {b['unresolved']}")
    for m in b["flow_modules"]:
        print(f"  - {m['import']} -> {m['path']} ({len(m['code'])} байт)")


if __name__ == "__main__":
    main()
