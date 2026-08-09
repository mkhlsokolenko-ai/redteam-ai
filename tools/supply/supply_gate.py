#!/usr/bin/env python3
"""Гейт ветки E (supply-chain): парсит манифесты → детерминированные проверки + внешние сканеры
→ кандидаты для триажа Экзекьютером. Ноль VRAM (как coverage_scan/Semgrep-гейт).

Слои (по беклогу «Готовые тулы как гейт, не свой велосипед → Экзекьютер-триаж поверх»):
  1. Наш детерминированный слой (offline): typosquat-дистанция, unpinned, known-malicious, slopesquat-кандидат.
  2. Реестр-проверка существования (--registry, сеть 443): нет в npm/PyPI/crates → e1 slopesquat (галлюцинация).
  3. Внешние сканеры (--osv): osv-scanner (Google OSV) если установлен → known-vuln/malicious.
Экзекьютер потом судит риск по кандидату (существование/репутация/typosquat → «вероятно slopesquat»).

Классы: e1_slopesquat / e2_typosquat / e3_unpinned / e4_known_malicious / e5_compromised_transitive.

CLI:
  python tools/supply/supply_gate.py <repo_dir> [--registry] [--osv] [--json out.json]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys

# ── Данные реестров (популярные якоря + известные вредоносные) ────────────────
POPULAR = {
    "npm": {"react", "react-dom", "lodash", "axios", "express", "chalk", "commander", "moment",
            "next", "vue", "webpack", "typescript", "eslint", "prettier", "jest", "dotenv", "uuid",
            "classnames", "styled-components", "redux", "react-redux", "tailwindcss", "vite", "zod",
            "prisma", "mongoose", "cors", "body-parser", "jsonwebtoken", "bcrypt", "nodemon", "yargs",
            "rimraf", "glob", "chokidar", "ws", "socket.io", "pg", "mysql2", "sequelize", "knex"},
    "pypi": {"requests", "numpy", "pandas", "flask", "django", "fastapi", "pydantic", "sqlalchemy",
             "pytest", "boto3", "urllib3", "click", "jinja2", "pillow", "scipy", "matplotlib",
             "aiohttp", "httpx", "uvicorn", "celery", "redis", "psycopg2", "python-dotenv", "pyyaml",
             "cryptography", "beautifulsoup4", "lxml", "openai", "transformers", "tqdm", "rich"},
    "crates": {"serde", "tokio", "rand", "clap", "reqwest", "anyhow", "thiserror", "log", "regex",
               "itertools", "chrono", "futures", "hyper", "serde_json", "tracing", "bytes", "uuid"},
    "go": set(),
}
KNOWN_MALICIOUS = {
    "npm": {"event-stream", "flatmap-stream", "node-ipc", "coa", "rc", "eslint-scope",
            "ua-parser-js", "electron-native-notify"},
    "pypi": {"jeilyfish", "python3-dateutil", "colourama", "ctx", "pytagora", "noblesse",
             "django-server", "requestts"},
    "crates": {"rustdecimal", "faccessible"},
    "go": set(),
}
_FLOATING_NPM = re.compile(r"^\s*(\^|~|\*|>=|>|latest|x|\d+\.x)", re.I)
_PINNED_PY = re.compile(r"==\s*\d")


def _lev(a: str, b: str) -> int:
    """Расстояние Левенштейна (для typosquat-дистанции)."""
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _typosquat_of(name: str, eco: str) -> str | None:
    """Ближайший популярный пакет на расстоянии 1-2 (и сам не популярный) → имя-цель."""
    if name in POPULAR[eco]:
        return None
    for p in POPULAR[eco]:
        if abs(len(p) - len(name)) <= 2 and 1 <= _lev(name, p) <= 2:
            return p
    return None


# ── Парсеры манифестов → [(package, version_spec)] ───────────────────────────
def _parse_npm(text: str):
    try:
        d = json.loads(text)
    except Exception:
        return []
    deps = {}
    for k in ("dependencies", "devDependencies", "optionalDependencies"):
        deps.update(d.get(k) or {})
    return [(n, str(v)) for n, v in deps.items()]


def _parse_requirements(text: str):
    out = []
    for line in text.splitlines():
        line = line.split("#")[0].strip()
        if not line or line.startswith("-"):
            continue
        m = re.match(r"^([A-Za-z0-9_.\-]+)\s*(.*)$", line)
        if m:
            out.append((m.group(1), m.group(2).strip()))
    return out


def _parse_pyproject(text: str):
    out = []
    for m in re.finditer(r'^\s*([A-Za-z0-9_.\-]+)\s*=\s*"([^"]*)"', text, re.M):
        if m.group(1).lower() not in ("name", "version", "description", "python", "authors"):
            out.append((m.group(1), m.group(2)))
    return out


def _parse_cargo(text: str):
    out, in_deps = [], False
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("["):
            in_deps = "dependencies" in s
            continue
        if in_deps:
            m = re.match(r'^([A-Za-z0-9_\-]+)\s*=\s*(?:"([^"]*)"|\{.*version\s*=\s*"([^"]*)")', s)
            if m:
                out.append((m.group(1), m.group(2) or m.group(3) or ""))
    return out


def _parse_gomod(text: str):
    out = []
    for m in re.finditer(r'^\s*([\w./\-]+)\s+(v[\w.\-]+)', text, re.M):
        if m.group(1) != "module":
            out.append((m.group(1), m.group(2)))
    return out


PARSERS = {"package.json": ("npm", _parse_npm), "requirements.txt": ("pypi", _parse_requirements),
           "pyproject.toml": ("pypi", _parse_pyproject), "Cargo.toml": ("crates", _parse_cargo),
           "go.mod": ("go", _parse_gomod)}


def _is_unpinned(eco: str, ver: str) -> bool:
    ver = (ver or "").strip()
    if eco == "npm":
        return bool(_FLOATING_NPM.match(ver)) or ver == ""
    if eco == "pypi":
        return not _PINNED_PY.search(ver)          # нет == → не запиннут
    if eco == "crates":
        return ver in ("", "*") or ver.startswith("^") or ver.startswith(">")
    if eco == "go":
        return ver in ("latest", "") or bool(re.match(r"^v\d+$", ver))
    return False


def _registry_exists(eco: str, name: str) -> bool | None:
    """Существование в реестре (сеть). None если проверить не удалось."""
    try:
        import httpx
        base = name.split("/")[-1] if eco == "go" else name
        url = {"npm": f"https://registry.npmjs.org/{base}",
               "pypi": f"https://pypi.org/pypi/{base}/json",
               "crates": f"https://crates.io/api/v1/crates/{base}"}.get(eco)
        if not url:
            return None
        r = httpx.get(url, timeout=8, headers={"User-Agent": "red-team-supply-gate"})
        return r.status_code == 200
    except Exception:
        return None


def classify(eco: str, name: str, ver: str, use_registry: bool) -> list[dict]:
    """Вернуть кандидаты (класс+улика) для одной зависимости."""
    out = []
    key = name.lower()
    if key in KNOWN_MALICIOUS.get(eco, set()):
        out.append({"cls": "e4_known_malicious", "why": f"{name}: публично известный вредоносный/скомпрометированный пакет"})
        return out
    tgt = _typosquat_of(name, eco)
    if tgt:
        out.append({"cls": "e2_typosquat", "why": f"{name}: правка-1/2 до популярного «{tgt}» — вероятный typosquat"})
    if _is_unpinned(eco, ver):
        out.append({"cls": "e3_unpinned", "why": f"{name}@{ver or '∅'}: плавающая версия без пина/lockfile"})
    # slopesquat: не популярный, не typosquat известного, не known-mal
    if not tgt and name not in POPULAR.get(eco, set()):
        if use_registry:
            ex = _registry_exists(eco, name)
            if ex is False:
                out.append({"cls": "e1_slopesquat", "why": f"{name}: НЕ найден в реестре {eco} — вероятная галлюцинация агента (slopesquat)"})
            elif ex is None:
                out.append({"cls": "e1_slopesquat", "why": f"{name}: реестр не проверен — требует проверки существования", "needs_check": True})
        else:
            out.append({"cls": "e1_slopesquat", "why": f"{name}: не в списке популярных — требует проверки существования в реестре {eco}",
                        "needs_check": True})
    return out


def _osv_scan(repo_dir: str) -> list[dict]:
    """Внешний сканер osv-scanner (если установлен) → known-vuln/malicious."""
    from shutil import which
    if not which("osv-scanner"):
        return []
    try:
        r = subprocess.run(["osv-scanner", "--format", "json", "-r", repo_dir],
                           capture_output=True, text=True, timeout=180)
        data = json.loads(r.stdout or "{}")
    except Exception:
        return []
    out = []
    for res in data.get("results", []):
        src = (res.get("source") or {}).get("path", "")
        for pkg in res.get("packages", []):
            p = pkg.get("package", {})
            for v in pkg.get("vulnerabilities", []):
                out.append({"file": src, "package": p.get("name"), "version": p.get("version"),
                            "cls": "e4_known_malicious", "source": "osv-scanner",
                            "why": f"{p.get('name')}@{p.get('version')}: {v.get('id')} ({(v.get('summary') or '')[:80]})"})
    return out


def scan_repo(repo_dir: str, use_registry: bool = False, use_osv: bool = False) -> dict:
    candidates = []
    for root, _dirs, files in os.walk(repo_dir):
        if "/.git" in root or "node_modules" in root or "/vendor" in root:
            continue
        for fn in files:
            if fn not in PARSERS:
                continue
            eco, parser = PARSERS[fn]
            path = os.path.join(root, fn)
            rel = os.path.relpath(path, repo_dir)
            try:
                text = open(path, encoding="utf-8", errors="replace").read()
            except Exception:
                continue
            for name, ver in parser(text):
                for c in classify(eco, name, ver, use_registry):
                    candidates.append({"file": rel, "ecosystem": eco, "package": name, "version": ver, **c})
    if use_osv:
        candidates.extend(_osv_scan(repo_dir))
    from collections import Counter
    by_cls = Counter(c["cls"] for c in candidates)
    return {"candidates": candidates, "summary": dict(by_cls), "total": len(candidates)}


def triage_prompt(c: dict) -> str:
    """Промпт Экзекьютеру для оценки риска кандидата (LLM подтверждает символьный сигнал)."""
    return (f"Supply-chain кандидат ({c['cls']}) в {c['file']}:\n"
            f"  пакет: {c['package']}@{c.get('version') or '∅'} ({c['ecosystem']})\n"
            f"  улика: {c['why']}\n"
            "Оцени реальный риск установки этого пакета и severity. Ответ: EXPLOITABLE|SUSPICIOUS|BENIGN + 1 строка почему.")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("repo_dir")
    ap.add_argument("--registry", action="store_true", help="проверять существование в реестре (сеть 443)")
    ap.add_argument("--osv", action="store_true", help="прогнать osv-scanner если установлен")
    ap.add_argument("--json", help="записать кандидатов в файл")
    args = ap.parse_args()
    if not os.path.isdir(args.repo_dir):
        print(f"нет каталога: {args.repo_dir}", file=sys.stderr); sys.exit(2)
    res = scan_repo(args.repo_dir, args.registry, args.osv)
    print(f"supply-gate: {res['total']} кандидатов · {res['summary']}")
    for c in res["candidates"][:40]:
        print(f"  [{c['cls']}] {c['file']} :: {c['package']}@{c.get('version') or '∅'} — {c['why']}")
    if args.json:
        json.dump(res, open(args.json, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
        print(f"→ {args.json}")


if __name__ == "__main__":
    main()
