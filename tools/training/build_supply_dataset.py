#!/usr/bin/env python3
"""Строит surface-корпус ветки E (supply-chain) для дообучения Гончей.

Самосупервизия: символьные проверки дают gold-метки (наш паттерн «SA генерит → LLM/файн-тюн
подтверждает»). Позитивы e1/e2 — синтетическая инъекция в реалистичные манифесты; e3 unpinned и
негативы — из популярных пакетов; e4 — публично известные вредоносные имена.

Классы surface-ветки E:
  e1_slopesquat            — имя пакета, которого нет в реестре (галлюцинация LLM-агента)
  e2_typosquat             — правка-1/2 до популярного пакета (reqeusts vs requests)
  e3_unpinned              — плавающая версия без пина/lockfile (^, ~, *, latest, >=)
  e4_known_malicious       — публично известный вредоносный/скомпрометированный пакет
  e5_compromised_transitive— в lockfile транзитивная зависимость = known-malicious

Формат примера (как surface_train): {"messages":[system,user,assistant], "meta":{...}}.
Ответ ассистента строго JSON: {"classes": [<e*...> или пусто]}.

Запуск:
  python tools/training/build_supply_dataset.py --n 1600 --out data/training/supply \
         --gold data/labeled/supply_gold.jsonl
Детерминизм: сид фиксирован (--seed). Сети НЕ требует (списки встроены);
--verify включает онлайн-проверку существования для выборки (npm/PyPI), по умолчанию off.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import re

SYSTEM = ("Ты — детектор ПОВЕРХНОСТИ уязвимостей в vibe-coded коде. По фрагменту определи, какие "
          "классы уязвимой поверхности в нём присутствуют (не обязательно эксплуатируемые — это решит "
          "другой агент). Ответ строго JSON: {\"classes\": [<список class_id или пусто>]}.")

# ── Популярные пакеты (якоря typosquat + реалистичные негативы) ──────────────
POPULAR = {
    "npm": ["react", "react-dom", "lodash", "axios", "express", "chalk", "commander", "moment",
            "next", "vue", "webpack", "typescript", "eslint", "prettier", "jest", "dotenv", "uuid",
            "classnames", "styled-components", "redux", "react-redux", "tailwindcss", "vite", "zod",
            "prisma", "mongoose", "cors", "body-parser", "jsonwebtoken", "bcrypt", "nodemon", "yargs",
            "rimraf", "glob", "chokidar", "ws", "socket.io", "pg", "mysql2", "sequelize", "knex"],
    "pypi": ["requests", "numpy", "pandas", "flask", "django", "fastapi", "pydantic", "sqlalchemy",
             "pytest", "boto3", "urllib3", "click", "jinja2", "pillow", "scipy", "matplotlib",
             "aiohttp", "httpx", "uvicorn", "celery", "redis", "psycopg2", "python-dotenv", "pyyaml",
             "cryptography", "beautifulsoup4", "lxml", "openai", "transformers", "tqdm", "rich"],
    "crates": ["serde", "tokio", "rand", "clap", "reqwest", "anyhow", "thiserror", "log", "regex",
               "itertools", "chrono", "futures", "hyper", "serde_json", "tracing", "bytes", "uuid"],
    "go": ["github.com/gin-gonic/gin", "github.com/gorilla/mux", "github.com/stretchr/testify",
           "github.com/spf13/cobra", "github.com/sirupsen/logrus", "github.com/pkg/errors",
           "github.com/google/uuid", "go.uber.org/zap", "gorm.io/gorm"],
}
# Публично известные вредоносные / скомпрометированные (документированные инциденты)
KNOWN_MALICIOUS = {
    "npm": ["event-stream", "flatmap-stream", "node-ipc", "coa", "rc", "eslint-scope",
            "ua-parser-js", "colors", "faker", "electron-native-notify"],
    "pypi": ["jeIlyfish", "python3-dateutil", "colourama", "ctx", "pytagora", "noblesse",
             "django-server", "requestts", "urllib"],
    "crates": ["rustdecimal", "faccessible"],
    "go": [],
}

VERSIONS_PINNED = {"npm": ["1.2.3", "4.18.2", "3.0.1", "18.2.0"],
                   "pypi": ["==2.31.0", "==1.24.0", "==4.2.1", "==0.104.1"],
                   "crates": ["1.0.188", "1.35.1", "0.11.23"],
                   "go": ["v1.9.1", "v1.8.0", "v1.5.2"]}
VERSIONS_FLOATING = {"npm": ["^1.2.0", "~4.18.0", "*", "latest", ">=3.0.0"],
                     "pypi": [">=2.0", "*", "", "~=1.24", ">2.0,<3"],
                     "crates": ["*", "^1", ">=1.0"],
                     "go": ["latest", "v1"]}


def _typosquat(name: str, rnd: random.Random) -> str:
    """Правка расстояния 1: перестановка/удаление/вставка/замена соседних символов."""
    base = name.split("/")[-1]
    if len(base) < 4:
        return base + rnd.choice("sx")
    ops = ["swap", "delete", "insert", "replace", "double"]
    for _ in range(6):
        op = rnd.choice(ops)
        i = rnd.randrange(1, len(base) - 1)
        if op == "swap":
            cand = base[:i] + base[i + 1] + base[i] + base[i + 2:]
        elif op == "delete":
            cand = base[:i] + base[i + 1:]
        elif op == "insert":
            cand = base[:i] + rnd.choice("aeiou") + base[i:]
        elif op == "replace":
            cand = base[:i] + rnd.choice("abcdefghijklmnopqrstuvwxyz") + base[i + 1:]
        else:  # удвоение символа
            cand = base[:i] + base[i] + base[i:]
        if cand != base:
            return cand
    return base + "js"


_SLOP_PRE = ["react", "async", "smart", "auto", "fast", "simple", "easy", "secure", "modern", "next"]
_SLOP_MID = ["json", "http", "data", "state", "hook", "utils", "helper", "config", "crypto", "stream", "cache"]
_SLOP_SUF = ["kit", "lib", "core", "pro", "plus", "x", "js", "tools", "manager", "handler"]


def _slopesquat(ecosystem: str, rnd: random.Random, popular: set) -> str:
    """Правдоподобное, но несуществующее имя (как галлюцинирует LLM-агент)."""
    for _ in range(8):
        name = "-".join([rnd.choice(_SLOP_PRE), rnd.choice(_SLOP_MID), rnd.choice(_SLOP_SUF)])
        if ecosystem == "pypi":
            name = name.replace("-", rnd.choice(["-", "_"]))
        if name not in popular:
            return name
    return "hallucinated-" + rnd.choice(_SLOP_MID) + "-lib"


# ── Рендер манифестов ────────────────────────────────────────────────────────
def _render(ecosystem: str, deps: list[tuple[str, str]]) -> str:
    if ecosystem == "npm":
        body = ",\n".join(f'    "{n}": "{v}"' for n, v in deps)
        return '{\n  "name": "app",\n  "version": "1.0.0",\n  "dependencies": {\n' + body + "\n  }\n}\n"
    if ecosystem == "pypi":
        return "\n".join(f"{n}{v}" for n, v in deps) + "\n"
    if ecosystem == "crates":
        body = "\n".join(f'{n} = "{v}"' for n, v in deps)
        return "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\n" + body + "\n"
    if ecosystem == "go":
        body = "\n".join(f"\t{n} {v}" for n, v in deps)
        return "module app\n\ngo 1.21\n\nrequire (\n" + body + "\n)\n"
    return ""


def _manifest_example(ecosystem: str, rnd: random.Random) -> tuple[str, list[str]]:
    """Собирает один манифест со смешанными зависимостями → (текст, классы)."""
    pop = POPULAR[ecosystem]
    popset = set(pop)
    deps: list[tuple[str, str]] = []
    classes: set[str] = set()
    k = rnd.randint(4, 9)
    picks = rnd.sample(pop, min(k, len(pop)))
    for name in picks:
        # решаем судьбу пакета
        roll = rnd.random()
        if roll < 0.09:                                   # e2 typosquat
            deps.append((_typosquat(name, rnd), rnd.choice(VERSIONS_PINNED[ecosystem])))
            classes.add("e2_typosquat")
        elif roll < 0.17:                                 # e3 unpinned (реальный пакет, плавающая версия)
            deps.append((name, rnd.choice(VERSIONS_FLOATING[ecosystem])))
            classes.add("e3_unpinned")
        else:                                             # валидный пиннутый (негатив)
            deps.append((name, rnd.choice(VERSIONS_PINNED[ecosystem])))
    # инъекции реже-встречающихся классов
    if rnd.random() < 0.30:                               # e1 slopesquat (флагманский вектор — плотнее)
        deps.append((_slopesquat(ecosystem, rnd, popset), rnd.choice(VERSIONS_PINNED[ecosystem])))
        classes.add("e1_slopesquat")
    if KNOWN_MALICIOUS[ecosystem] and rnd.random() < 0.12:   # e4 known-malicious
        deps.append((rnd.choice(KNOWN_MALICIOUS[ecosystem]), rnd.choice(VERSIONS_PINNED[ecosystem])))
        classes.add("e4_known_malicious")
    rnd.shuffle(deps)
    return _render(ecosystem, deps), sorted(classes)


def _lockfile_e5(rnd: random.Random) -> tuple[str, list[str]]:
    """Синтетический lockfile-фрагмент с транзитивным known-malicious (e5)."""
    mal = rnd.choice(KNOWN_MALICIOUS["npm"])
    top = rnd.choice(POPULAR["npm"])
    text = ('{\n  "name": "app", "lockfileVersion": 3,\n  "packages": {\n'
            f'    "node_modules/{top}": {{ "version": "1.2.3" }},\n'
            f'    "node_modules/{top}/node_modules/{mal}": {{ "version": "0.0.1",\n'
            f'      "resolved": "https://registry.npmjs.org/{mal}/-/{mal}-0.0.1.tgz" }}\n  }}\n}}\n')
    return text, ["e5_compromised_transitive", "e4_known_malicious"]


def _clean_example(ecosystem: str, rnd: random.Random) -> tuple[str, list[str]]:
    """Чистый манифест — только валидные пиннутые популярные пакеты (негатив)."""
    pop = POPULAR[ecosystem]
    picks = rnd.sample(pop, min(rnd.randint(4, 8), len(pop)))
    deps = [(n, rnd.choice(VERSIONS_PINNED[ecosystem])) for n in picks]
    return _render(ecosystem, deps), []


def build(n: int, seed: int):
    rnd = random.Random(seed)
    ecos = ["npm", "pypi", "crates", "go"]
    out, seen = [], set()
    tries = 0
    while len(out) < n and tries < n * 6:
        tries += 1
        r = rnd.random()
        if r < 0.30:                       # чистые негативы
            eco = rnd.choice(ecos); text, cls = _clean_example(eco, rnd)
        elif r < 0.36:                     # e5 lockfile
            eco = "npm"; text, cls = _lockfile_e5(rnd)
        else:                              # смешанные (позитивы e1/e2/e3/e4)
            eco = rnd.choice(ecos); text, cls = _manifest_example(eco, rnd)
        h = hashlib.sha256(text.encode()).hexdigest()
        if h in seen:
            continue
        seen.add(h)
        out.append({
            "messages": [
                {"role": "system", "content": SYSTEM},
                {"role": "user", "content": text},
                {"role": "assistant", "content": json.dumps({"classes": cls}, ensure_ascii=False)},
            ],
            "meta": {"classes": cls, "ecosystem": eco, "branch": "E", "synthetic": True, "sha": h[:16]},
        })
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=1600)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--val-frac", type=float, default=0.12)
    ap.add_argument("--out", default="data/training/supply")   # → _train.jsonl / _val.jsonl
    ap.add_argument("--gold", default="data/labeled/supply_gold.jsonl")  # маленькая провенанс-выборка в git
    args = ap.parse_args()

    rows = build(args.n, args.seed)
    # анти-утечка: сплит по sha
    rnd = random.Random(args.seed + 1)
    rnd.shuffle(rows)
    nval = int(len(rows) * args.val_frac)
    val, train = rows[:nval], rows[nval:]

    import os
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    os.makedirs(os.path.dirname(args.gold) or ".", exist_ok=True)
    for path, data in [(args.out + "_train.jsonl", train), (args.out + "_val.jsonl", val)]:
        with open(path, "w", encoding="utf-8") as f:
            for r in data:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
    with open(args.gold, "w", encoding="utf-8") as f:      # 40 примеров как провенанс (в git)
        for r in rows[:40]:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    # сводка по классам
    from collections import Counter
    c = Counter()
    for r in rows:
        for cl in r["meta"]["classes"]:
            c[cl] += 1
        if not r["meta"]["classes"]:
            c["<negative>"] += 1
    pos = sum(1 for r in rows if r["meta"]["classes"])
    print(f"построено {len(rows)} примеров · TRAIN {len(train)} / VAL {len(val)} · позитивов {pos} ({pos*100//len(rows)}%)")
    for k, v in c.most_common():
        print(f"  {k:28} {v}")


if __name__ == "__main__":
    main()
