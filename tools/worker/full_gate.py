#!/usr/bin/env python3
"""ПОЛНЫЙ символьный гейт продукта (не огрызок): Semgrep(AI-native правила) + CodeQL(taint) +
supply_gate(supply-chain) + isolation_gate(sandbox-escape) → нормализованные кандидаты
{cls,file,line,code,gate} для Экзекьютера.

«SA генерит → LLM подтверждает»: детерминированные гейты дают поверхность (0 доп. VRAM),
каждый кандидат идёт на exploit-триаж Экзекьютеру. Каждый гейт в try/except — падение одного
не рушит прогон. CODEQL_ENABLE=0 отключает CodeQL (для fast-тира по латентности).

Использование как модуль: from full_gate import full_gate; cands = full_gate(repo_dir)
CLI: python full_gate.py <repo_dir> [--json out.json]
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
for sub in ("tools/codeql", "tools/supply", "tools/audit"):
    sys.path.insert(0, os.path.join(ROOT, sub))

CLASSES = ["a3_sqli", "a5_cmdi", "path_traversal", "unsafe_deserialization", "b1_missing_rls", "b2_idor", "b2c_route_no_auth",
           "b3_service_role_client", "c3_cloud_misconfig", "c5_public_share", "d2_ssrf",
           "b5_prompt_injection", "b7_agent_tools", "b8_sandbox_escape", "c1_embed_egress",
           "c2_vector_egress", "d3_rag_ingest", "d4_insecure_output", "d5_sysprompt_leak",
           "b5b_cot_forgery", "openai-missing-moderation"]        # +2 расширение таксономии (19)

SEMGREP = os.environ.get("SEMGREP_BIN", "semgrep")
RULES = os.environ.get("RULES_DIR", os.path.join(ROOT, "tools/semgrep-rules"))
MAX_PER_REPO = int(os.environ.get("GATE_MAX_PER_REPO", "60"))
CODEQL_ENABLE = os.environ.get("CODEQL_ENABLE", "1") == "1"


def _cls_of(check_id: str) -> str | None:
    cid = (check_id or "").lower()
    for c in CLASSES:
        if c in cid or c.split("_")[0] in cid.split("."):
            return c
    return None


def _read_snippet(path: str, line: int, ctx: int = 14) -> str:
    """±ctx строк вокруг line из файла (для CodeQL-кандидатов, где есть только path:line)."""
    try:
        with open(path, "r", errors="ignore") as f:
            lines = f.readlines()
        lo = max(0, line - 1 - ctx)
        hi = min(len(lines), line + ctx)
        return "".join(lines[lo:hi])[:4000]
    except Exception:
        return ""


def _semgrep(repo_dir: str) -> list[dict]:
    try:
        sg = subprocess.run([SEMGREP, "--config", RULES, "--json", "--quiet", "--timeout", "60",
                             "--max-target-bytes", "1000000", repo_dir],
                            capture_output=True, timeout=1200)
        results = json.loads(sg.stdout or "{}").get("results", [])
    except Exception as e:
        print(f"[semgrep FAIL] {e}", file=sys.stderr)
        return []
    out = []
    for r in results:
        cls = _cls_of(r.get("check_id", ""))
        if not cls:
            continue
        out.append({"cls": cls, "mapped": True, "rule": r.get("check_id", ""),
                    "file": os.path.relpath(r["path"], repo_dir),
                    "line": r.get("start", {}).get("line", 0),
                    "code": (r.get("extra", {}).get("lines", "") or "")[:4000], "gate": "semgrep"})
    return out


def _detect_langs(repo_dir: str) -> list[str]:
    exts = {"python": (".py",), "javascript": (".js", ".jsx", ".ts", ".tsx")}
    found = set()
    for root, _, files in os.walk(repo_dir):
        if "/.git" in root:
            continue
        for f in files:
            for lang, es in exts.items():
                if f.endswith(es):
                    found.add(lang)
        if len(found) == len(exts):
            break
    return list(found)


def _codeql(repo_dir: str) -> list[dict]:
    if not CODEQL_ENABLE:
        return []
    try:
        import codeql_gate
    except Exception as e:
        print(f"[codeql import FAIL] {e}", file=sys.stderr)
        return []
    from collections import Counter
    out, per_rule = [], Counter()
    for lang in _detect_langs(repo_dir):
        try:
            cands = codeql_gate.codeql_scan(repo_dir, lang=lang)
        except Exception as e:
            print(f"[codeql {lang} FAIL] {e}", file=sys.stderr)
            continue
        for c in cands:
            cls = c.get("cls")
            rid = c.get("ruleId") or cls
            mapped = cls in CLASSES            # наш класс → Экзекьютер; иначе нативный CWE (флагаем всё)
            if not mapped:
                per_rule[rid] += 1
                if per_rule[rid] > 5:          # кап на шумное правило (напр. missing-rate-limiting), не флудим
                    continue
                cls = rid                      # родное имя правила CodeQL как класс
            import urllib.parse as _up
            path = _up.unquote(c.get("path", ""))          # SARIF отдаёт %20 → декодируем
            abspath = path if os.path.isabs(path) else os.path.join(repo_dir, path)
            rel = os.path.relpath(abspath, repo_dir)       # ВСЕГДА относительный (не течёт /tmp/rtscan_)
            fl = "/" + rel.replace("\\", "/")
            if any(d in fl for d in ("/_design", "/uploads/", "/node_modules/", "/dist/", "/build/", "/data/bench/", "/vendor/")):
                continue                                    # не код (дизайн/аплоады/бенчи)
            line = c.get("line", 0)
            out.append({"cls": cls, "mapped": mapped, "rule": rid, "file": rel,
                        "line": line, "code": _read_snippet(abspath, line) or (c.get("taint_path") or ""),
                        "gate": "codeql"})
    return out


def _gates(repo_dir: str) -> list[dict]:
    """supply_gate + isolation_gate через run_all_gates.run (конфиг/зависимости, code=триаж-контекст)."""
    try:
        import run_all_gates
        res = run_all_gates.run(repo_dir, use_registry=False, use_osv=False)
    except Exception as e:
        print(f"[gates FAIL] {e}", file=sys.stderr)
        return []
    out, iso_n = [], 0
    ISO_CAP = int(os.environ.get("ISO_CAP", "8"))
    for c in res.get("candidates", []):
        cls = c.get("cls")
        if cls not in CLASSES:
            continue
        # isolation-гейт (b8) флудит одиночными medium-сигналами (каждый mount/cap/скрипт) на инфра-репо.
        # Оставляем ТОЛЬКО реальные escape-комбо (critical/high: privileged+mount+host-ns / secret-reachable
        # / escape_chain / exfil_capable) + жёсткий кап. Убирает флуд 60× b8 без потери настоящих escape'ов.
        if c.get("gate") == "isolation":
            if c.get("severity") not in ("critical", "high"):
                continue
            iso_n += 1
            if iso_n > ISO_CAP:
                continue
        out.append({"cls": cls, "mapped": True, "file": c.get("file", ""), "line": c.get("line", 0),
                    "code": (c.get("triage") or c.get("why") or "")[:4000], "gate": c.get("gate", "gate")})
    return out


def secret_scan(repo_dir: str) -> list[dict]:
    """Секрет-вахта (gitleaks, MIT): секреты в коде + git-истории. Детерминированно (без Экзекьютера)."""
    GITLEAKS = os.environ.get("GITLEAKS_BIN", "gitleaks")
    import tempfile
    rep = os.path.join(tempfile.gettempdir(), f"gl_{os.getpid()}_{abs(hash(repo_dir)) % 99999}.json")
    out = []
    try:
        subprocess.run([GITLEAKS, "detect", "--source", repo_dir, "--report-format", "json",
                        "--report-path", rep, "--exit-code", "0", "--no-banner"],
                       capture_output=True, timeout=300)
        if os.path.exists(rep):
            # анти-шум: датасеты/бенчи/дизайн/depы — НЕ код (gitleaks флагал каждую строку *.raw.jsonl)
            SKIP_EXT = (".jsonl", ".ndjson", ".min.js", ".map", ".lock", ".csv", ".tsv", ".parquet")
            SKIP_DIR = ("/data/", "/node_modules/", "/_design", "/uploads/", "/dist/", "/build/",
                        "/vendor/", "/bench/", "/fixtures/", "/__pycache__/", "/.git/")
            from collections import Counter as _C
            per_file = _C()
            for s in (json.load(open(rep)) or []):
                f = s.get("File", "")
                fl = "/" + f.replace("\\", "/")
                if f.lower().endswith(SKIP_EXT) or any(d in fl for d in SKIP_DIR):
                    continue
                per_file[f] += 1
                if per_file[f] > 3:                        # не флудить одним файлом
                    continue
                out.append({"cls": "secret_leak", "file": f, "line": s.get("StartLine", 0),
                            "rule": s.get("RuleID", ""), "gate": "gitleaks", "secret": True})
                if len(out) >= 25:
                    break
    except Exception as e:
        print(f"[gitleaks FAIL] {e}", file=sys.stderr)
    finally:
        try:
            os.remove(rep)
        except Exception:
            pass
    return out


# ── RECALL-ГЕЙТ (обученный LLM-детектор): Гончая v3 = ai-native + классика в одном ──
# Роль детектора (не фильтра): проходим код файлами/чанками через Гончую → класс-кандидаты.
# Семгреп/CodeQL/isolation = дополняют/уточняют. RECALL_ENABLE=0 отключает (fallback на сканеры).
# Классик-детектор (Gemma/Codestral :8903) УБРАН — v3 покрывает классику. GEMMA_URL по умолчанию ПУСТ:
# путь Геммы остаётся в коде (реверсивно через env), но по дефолту инертен (gemma_idx=[], _call→[]).
import urllib.request as _urlreq

HOUND_URL = os.environ.get("HOUND_URL", "http://127.0.0.1:8902")
GEMMA_URL = os.environ.get("GEMMA_URL", "")
RECALL_ENABLE = os.environ.get("RECALL_ENABLE", "1") == "1"
RECALL_EXT = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".py", ".sql", ".go", ".java", ".rb", ".php", ".vue", ".svelte")
RECALL_SKIP = ("node_modules", "/.git", "/dist", "/build", "/vendor", "/.venv", "/venv", "/__pycache__",
               ".min.js", "/test", "/tests", "/spec", "/migrations")
CHUNK_LINES = int(os.environ.get("RECALL_CHUNK_LINES", "80"))
MAX_CHUNKS = int(os.environ.get("RECALL_MAX_CHUNKS", "300"))   # SLA-баланс: 500→300 (латентность gates); tunable
RECALL_TIMEOUT = int(os.environ.get("RECALL_TIMEOUT", "300"))
# Пре-фильтр: в LLM-детекторы гоним ТОЛЬКО чанки с sink/source-паттернами (не весь boilerplate).
# Режет нагрузку на Gemma в разы, recall по релевантному коду сохраняется.
import re as _re
_INTEREST = _re.compile(
    r"\b(query|execute|exec|eval|system|spawn|subprocess|popen|fetch|axios|request|open|read|"
    r"sequelize|knex|prisma|mongoose|db\.|sql|cursor|params|req\.|request\.|body|input|"
    r"template|render|innerHTML|dangerouslySet|pickle|yaml\.load|deserialize|"
    r"embed|embedding|vectorstore|vector_store|index\.add|retriev|rag|prompt|system_prompt|"
    r"messages|llm|openai|anthropic|agent|tool|createClient|service_role|secret|token|api_?key)\b",
    _re.I)
# Классик-only пре-фильтр (#6): Гемма — КЛАССИК-детектор, ей ни к чему ai-native чанки (embed/prompt/llm/rag).
# Гоним в неё ТОЛЬКО чанки с классик-sink (SQLi/cmdi/ssrf/idor/authz/path/cloud) → кратно меньше вызовов.
# Taint-классику (a3/a5/d2) всё равно дублирует CodeQL/Semgrep в репо — Гемма фокусируется на своём.
_CLASSIC_INTEREST = _re.compile(
    r"\b(query|execute|exec|eval|system|spawn|subprocess|popen|child_process|os\.|fetch|axios|"
    r"request|urllib|requests\.|http|open|read|readfile|fs\.|path\.|sequelize|knex|prisma|mongoose|"
    r"db\.|sql|cursor|params|req\.|request\.|body|input|where|select|insert|update|delete|"
    r"authorize|authz|role|permission|policy|rls|session|user_id|owner|tenant|"
    r"service_role|createClient|bucket|s3|public|acl|mount|secret|token|api_?key|password)\b",
    _re.I)


def _post_json(url: str, payload: dict, timeout: int = None) -> dict:
    req = _urlreq.Request(url, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
    with _urlreq.urlopen(req, timeout=timeout or RECALL_TIMEOUT) as r:
        return json.load(r)


def _recall_llm(repo_dir: str) -> list[dict]:
    """Гончая(ai-native)+Gemma(классика) как ДЕТЕКТОРЫ: чанки кода → класс-кандидаты."""
    if not RECALL_ENABLE:
        return []
    chunks = []  # (file_rel, start_line, code)
    for root, dirs, files in os.walk(repo_dir):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "dist", "build", "vendor", ".venv", "venv", "__pycache__")]
        for fn in files:
            if not fn.lower().endswith(RECALL_EXT):
                continue
            fp = os.path.join(root, fn)
            rel = os.path.relpath(fp, repo_dir)
            if any(s in ("/" + rel.replace("\\", "/")) for s in RECALL_SKIP):
                continue
            try:
                with open(fp, "r", errors="ignore") as f:
                    lines = f.readlines()
            except Exception:
                continue
            for i in range(0, len(lines), CHUNK_LINES):
                code = "".join(lines[i:i + CHUNK_LINES]).strip()
                if len(code) < 40 or not _INTEREST.search(code):   # только код с sink/source-паттернами
                    continue
                chunks.append((rel, i + 1, code[:4000]))
                if len(chunks) >= MAX_CHUNKS:
                    break
            if len(chunks) >= MAX_CHUNKS:
                break
        if len(chunks) >= MAX_CHUNKS:
            break
    if not chunks:
        return []
    items = [{"code": c[2]} for c in chunks]
    # #6: Гончая видит ВСЕ чанки (ai-native), Гемме — только классик-подмножество (меньше вызовов Геммы = быстрее).
    gemma_idx = [] if not GEMMA_URL else [i for i, c in enumerate(chunks) if _CLASSIC_INTEREST.search(c[2])]
    gitems = [items[i] for i in gemma_idx]

    def _call(url, path, payload):
        if not payload:
            return []
        try:
            return _post_json(url + path, {"items": payload}).get("results", [])
        except Exception as e:
            print(f"[recall {path} FAIL] {e}", file=sys.stderr)
            return []

    # Гончая (ai-native, все чанки) ‖ Gemma (классика, подмножество) ПАРАЛЛЕЛЬНО → время = max, не сумма
    import concurrent.futures as _cf
    with _cf.ThreadPoolExecutor(max_workers=2) as ex:
        fh = ex.submit(_call, HOUND_URL, "/surface_batch", items)
        fg = ex.submit(_call, GEMMA_URL, "/classic_batch", gitems)
        hres, gres = fh.result(), fg.result()

    out = []
    for (rel, ln, _code), r in zip(chunks, hres):
        for cls in r.get("classes", []):
            if cls in CLASSES:
                out.append({"cls": cls, "file": rel, "line": ln, "code": _code, "gate": "hound", "mapped": True})
    for gi, r in zip(gemma_idx, gres):   # gres выровнен по gemma_idx (подмножеству)
        rel, ln, _code = chunks[gi]
        for cls in r.get("classes", []):
            cls = cls if cls in CLASSES else _cls_of(cls)
            if cls:
                out.append({"cls": cls, "file": rel, "line": ln, "code": _code, "gate": "gemma", "mapped": True})
    return out


def full_gate(repo_dir: str, codeql: bool | None = None) -> list[dict]:
    """Полный пайп: RECALL-детекторы (Гончая+Gemma) + Semgrep + CodeQL + supply/isolation → дедуп → cap.
    codeql=None → по env CODEQL_ENABLE; False → без CodeQL (fast-тир, низкая латентность)."""
    do_codeql = CODEQL_ENABLE if codeql is None else codeql
    cands = (_recall_llm(repo_dir) + _semgrep(repo_dir)
             + (_codeql(repo_dir) if do_codeql else []) + _gates(repo_dir))
    # Детерминированные сканеры (CodeQL/Semgrep/supply/isolation/gitleaks) — точные, их НЕ режем капом.
    # Шумные LLM-детекторы (hound/gemma) добираем до общего капа. Иначе hound вытеснял CodeQL-taint.
    LLM_GATES = {"hound", "gemma"}
    PER_FILE_CLS = int(os.environ.get("PER_FILE_CLS_CAP", "3"))   # антиспам: не более N (класс×файл) от LLM
    seen, scanners, llm = set(), [], []
    from collections import Counter as _C
    _pfc = _C()
    for c in cands:
        key = (c["cls"], c["file"], c["line"])
        if key in seen:
            continue
        seen.add(key)
        if c.get("gate") in LLM_GATES:
            fk = (c["cls"], c["file"])
            _pfc[fk] += 1
            if _pfc[fk] > PER_FILE_CLS:          # напр. 10× prompt-injection в одном файле → кап
                continue
            llm.append(c)
        else:
            scanners.append(c)
    return scanners + llm[:max(0, MAX_PER_REPO - len(scanners))]


def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("repo_dir")
    ap.add_argument("--json")
    a = ap.parse_args()
    cands = full_gate(a.repo_dir)
    from collections import Counter
    print(f"full_gate: {len(cands)} кандидатов · гейты {dict(Counter(c['gate'] for c in cands))} "
          f"· классы {dict(Counter(c['cls'] for c in cands))}")
    if a.json:
        json.dump(cands, open(a.json, "w", encoding="utf-8"), ensure_ascii=False, indent=1)


if __name__ == "__main__":
    main()
