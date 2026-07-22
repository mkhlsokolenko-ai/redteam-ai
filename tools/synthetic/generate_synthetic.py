#!/usr/bin/env python3
"""
Red Team AI — генератор синтетических примеров (Wizard-of-Oz LLM).

Закрывает тонкие классы датасета контролируемыми примерами с ГАРАНТИРОВАННЫМИ метками.
Первый заход: SQLi (A3) и command injection (A5) — почти пусты в реальном пуле
(ORM-стек их вытесняет), но нужны для полноты (table stakes, PRD v2 §2).

Подход: seed-примеры авторит LLM (в Wizard-of-Oz — я, ассистент) прямо здесь, каждый
как vulnerable/safe пара в vibe-стеке (Next.js route / Node / FastAPI). Тул нормализует
по схеме датасета (Data-Sourcing §6), параметрически размножает (варьирует
идентификаторы таблиц/колонок/параметров) для объёма и пишет JSONL с provenance.

Метки гарантированы конструкцией: vulnerable-seed → label=vulnerable, safe-seed → safe.
Никаких галлюцинаций меток — LLM генерит код, метку задаёт автор seed'а.

Запуск:  py tools/synthetic/generate_synthetic.py --variants 3
Выход:   data/synthetic/synthetic.jsonl (provenance=synthetic-llm)
"""
from __future__ import annotations

import argparse
import itertools
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT_DIR = ROOT / "data" / "synthetic"
OUT_DIR.mkdir(parents=True, exist_ok=True)

# Пулы для параметрической вариативности (подстановка в {TBL}/{COL}/{PARAM}/{CMD}).
POOLS = {
    "TBL": ["users", "orders", "invoices", "documents", "tickets", "projects"],
    "COL": ["email", "username", "slug", "order_id", "customer_id", "ref"],
    "PARAM": ["id", "q", "search", "name", "ref"],
    "CMD": ["ping", "convert", "ffmpeg -i", "gzip", "nslookup"],
}

# ---------------------------------------------------------------------------
# SEED-примеры (авторит LLM). Каждый: класс, стек, язык, метка, severity, код,
# обоснование, эталонный фикс. {PLACEHOLDER} размножаются из POOLS.
# ---------------------------------------------------------------------------
SEEDS = [
    # ---- A3 SQL injection ----
    {
        "vuln_type": "sqli", "stack": "next", "language": "typescript",
        "label": "vulnerable", "severity": "high",
        "file_path": "app/api/{TBL}/route.ts",
        "code": (
            "import {{ pool }} from '@/lib/db';\n\n"
            "export async function GET(req: Request) {{\n"
            "  const {PARAM} = new URL(req.url).searchParams.get('{PARAM}');\n"
            "  const {{ rows }} = await pool.query(\n"
            "    `SELECT * FROM {TBL} WHERE {COL} = '` + {PARAM} + `'`\n"
            "  );\n"
            "  return Response.json(rows);\n"
            "}}\n"
        ),
        "justification": "Пользовательский ввод {PARAM} конкатенируется в SQL-строку — "
                         "классический SQL injection.",
        "fix": "Параметризованный запрос: pool.query('SELECT * FROM {TBL} WHERE {COL} = $1', [{PARAM}]).",
    },
    {
        "vuln_type": "sqli", "stack": "next", "language": "typescript",
        "label": "safe", "severity": "low",
        "file_path": "app/api/{TBL}/route.ts",
        "code": (
            "import {{ pool }} from '@/lib/db';\n\n"
            "export async function GET(req: Request) {{\n"
            "  const {PARAM} = new URL(req.url).searchParams.get('{PARAM}');\n"
            "  const {{ rows }} = await pool.query(\n"
            "    'SELECT * FROM {TBL} WHERE {COL} = $1', [{PARAM}]\n"
            "  );\n"
            "  return Response.json(rows);\n"
            "}}\n"
        ),
        "justification": "Параметризованный запрос ($1) — ввод не попадает в текст SQL.",
        "fix": "",
    },
    {
        "vuln_type": "sqli", "stack": "node", "language": "python",
        "label": "vulnerable", "severity": "high",
        "file_path": "api/{TBL}.py",
        "code": (
            "@app.get('/{TBL}')\n"
            "def get_{TBL}({PARAM}: str):\n"
            "    cur = db.execute(f\"SELECT * FROM {TBL} WHERE {COL} = '{{{PARAM}}}'\")\n"
            "    return cur.fetchall()\n"
        ),
        "justification": "f-string подставляет {PARAM} прямо в SQL — SQL injection.",
        "fix": "db.execute('SELECT * FROM {TBL} WHERE {COL} = ?', ({PARAM},)).",
    },
    {
        "vuln_type": "sqli", "stack": "node", "language": "python",
        "label": "safe", "severity": "low",
        "file_path": "api/{TBL}.py",
        "code": (
            "@app.get('/{TBL}')\n"
            "def get_{TBL}({PARAM}: str):\n"
            "    cur = db.execute('SELECT * FROM {TBL} WHERE {COL} = ?', ({PARAM},))\n"
            "    return cur.fetchall()\n"
        ),
        "justification": "Плейсхолдер ? с кортежем параметров — инъекция невозможна.",
        "fix": "",
    },
    # ---- A5 command injection ----
    {
        "vuln_type": "cmdi", "stack": "next", "language": "typescript",
        "label": "vulnerable", "severity": "critical",
        "file_path": "app/api/{PARAM}/route.ts",
        "code": (
            "import {{ exec }} from 'child_process';\n\n"
            "export async function POST(req: Request) {{\n"
            "  const {{ {PARAM} }} = await req.json();\n"
            "  exec(`{CMD} ${{{PARAM}}}`, (err, stdout) => {{\n"
            "    /* ... */\n"
            "  }});\n"
            "  return Response.json({{ ok: true }});\n"
            "}}\n"
        ),
        "justification": "Ввод {PARAM} интерполируется в shell-команду exec() — "
                         "command injection (`; rm -rf /` и т.п.).",
        "fix": "execFile('{CMD}', [{PARAM}], cb) без shell + валидация ввода.",
    },
    {
        "vuln_type": "cmdi", "stack": "next", "language": "typescript",
        "label": "safe", "severity": "low",
        "file_path": "app/api/{PARAM}/route.ts",
        "code": (
            "import {{ execFile }} from 'child_process';\n\n"
            "const ALLOWED = /^[a-zA-Z0-9_.-]+$/;\n"
            "export async function POST(req: Request) {{\n"
            "  const {{ {PARAM} }} = await req.json();\n"
            "  if (!ALLOWED.test({PARAM})) return Response.json({{ error: 'bad input' }}, {{ status: 400 }});\n"
            "  execFile('{CMD}', [{PARAM}], (err, stdout) => {{ /* ... */ }});\n"
            "  return Response.json({{ ok: true }});\n"
            "}}\n"
        ),
        "justification": "execFile с массивом аргументов (без shell) + allowlist-валидация ввода.",
        "fix": "",
    },
    {
        "vuln_type": "cmdi", "stack": "node", "language": "python",
        "label": "vulnerable", "severity": "critical",
        "file_path": "api/{PARAM}.py",
        "code": (
            "import os\n\n"
            "@app.post('/{PARAM}')\n"
            "def run_{PARAM}({PARAM}: str):\n"
            "    os.system(f'{CMD} {{{PARAM}}}')\n"
            "    return {{'ok': True}}\n"
        ),
        "justification": "os.system с f-string по вводу {PARAM} — command injection.",
        "fix": "subprocess.run(['{CMD}', {PARAM}], shell=False) + валидация.",
    },
    {
        "vuln_type": "cmdi", "stack": "node", "language": "python",
        "label": "safe", "severity": "low",
        "file_path": "api/{PARAM}.py",
        "code": (
            "import subprocess, re\n\n"
            "@app.post('/{PARAM}')\n"
            "def run_{PARAM}({PARAM}: str):\n"
            "    if not re.fullmatch(r'[A-Za-z0-9_.-]+', {PARAM}):\n"
            "        return {{'error': 'bad input'}}, 400\n"
            "    subprocess.run(['{CMD}', {PARAM}], shell=False, timeout=5)\n"
            "    return {{'ok': True}}\n"
        ),
        "justification": "subprocess.run со списком аргументов (shell=False) + regex-валидация.",
        "fix": "",
    },
]


def render(seed: dict, subst: dict) -> dict:
    def fill(s: str) -> str:
        for k, v in subst.items():
            s = s.replace("{" + k + "}", v)
        # Литеральные скобки кода записаны удвоенными ({{ }}) — сворачиваем обратно.
        return s.replace("{{", "{").replace("}}", "}")
    return {
        "provenance": "synthetic-llm",
        "repo": "synthetic",
        "stack": seed["stack"],
        "language": seed["language"],
        "file_path": fill(seed["file_path"]),
        "vuln_type": seed["vuln_type"],
        "label": seed["label"],
        "severity": seed["severity"],
        "vuln_candidate": seed["vuln_type"] if seed["label"] == "vulnerable" else "none",
        "code_snippet": fill(seed["code"]),
        "justification": fill(seed["justification"]),
        "fix": fill(seed["fix"]),
    }


def subst_variants(seed: dict, n: int):
    """N детерминированных подстановок плейсхолдеров, встречающихся в seed."""
    hay = seed["code"] + seed["file_path"] + seed["justification"] + seed["fix"]
    used = [k for k in POOLS if ("{" + k + "}") in hay]
    if not used:
        return [{}]
    # Комбинируем пулы по индексу (циклически), берём первые n уникальных наборов.
    combos = []
    seen = set()
    for i in range(n * 3):
        s = {k: POOLS[k][i % len(POOLS[k])] for k in used}
        key = tuple(sorted(s.items()))
        if key not in seen:
            seen.add(key)
            combos.append(s)
        if len(combos) >= n:
            break
    return combos


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--variants", type=int, default=3, help="вариантов на seed")
    args = ap.parse_args()

    out = OUT_DIR / "synthetic.jsonl"
    rows = []
    for si, seed in enumerate(SEEDS):
        for vi, subst in enumerate(subst_variants(seed, args.variants)):
            rec = render(seed, subst)
            rec["id"] = f"syn-{seed['vuln_type']}-{seed['label']}-{si:02d}-{vi:02d}"
            rows.append(rec)

    with out.open("w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    # Баланс.
    import collections
    by_type = collections.Counter((r["vuln_type"], r["label"]) for r in rows)
    print(f"Сгенерировано: {len(rows)} примеров (seeds={len(SEEDS)}, variants={args.variants})")
    print("Баланс класс x метка:")
    for (vt, lab), c in sorted(by_type.items()):
        print(f"  {vt:6} {lab:11} {c}")
    print(f"\nJSONL: {out}")


if __name__ == "__main__":
    main()
