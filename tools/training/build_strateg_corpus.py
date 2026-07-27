#!/usr/bin/env python3
"""
Red Team AI — сбор обучающего корпуса Стратега-32B (QLoRA) из CONFIRMED-трейсов.

Источник: data/training/strateg_traces*.jsonl — каждая запись пишется ТОЛЬКО когда
Стратег сказал vuln=true И независимый Верификатор-8B вернул CONFIRMED (confirmed_by).
То есть все записи — чистые позитивы с полем `bundle` (код, который судил Стратег) и
таргетом {severity, reason, attack_chain}. Анти-коллапс §0.5: судья≠гейт≠обучаемый.

ШАГ-ФИЛЬТР ШУМА (явный, логируемый): repo/path матчатся против NOISE — тест-фикстуры и
сами пентест/сканер-фреймворки (`*.vuln.js`, `probes/`, `rule-cases/`, `supabase-pwn`,
`attacks/`, `/security/`, `benchmark`...). Иначе Стратег выучит «фикстура сканера =
уязвимость» (известный шум классов c5 prec~0.40 / d5 ~0.44). `--keep-noise` = аудит без фильтра.

Формат SFT (messages) — ПАРИТЕТ с боевым /judge (serve_strateg_deepseek.SYS):
  system = инструкция Стратега (с подставленным классом),
  user   = bundle[:12000],
  assistant = JSON {"vuln":true,"severity","reason","attack_chain":[...]}.

Выход: data/training/strateg_train.jsonl + strateg_val.jsonl
Запуск: py tools/training/build_strateg_corpus.py [--keep-noise] [--cap-per-class N] [--val-frac 0.15]
"""
from __future__ import annotations
import argparse, collections, glob, hashlib, json, random, re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "data" / "training"
TRACE_GLOB = str(ROOT / "data" / "training" / "strateg_traces*.jsonl")

# ПАРИТЕТ с tools/executor/serve_strateg_deepseek.py::SYS — при правке там синхронизировать здесь.
SYS = (
    "Ты — Стратег AppSec (второй независимый судья каскада). Тебе дают bundle: целевой файл + "
    "звенья потока данных + окружение (собрано статически). Класс-кандидат: {cls}. Реально ли "
    "это уязвимость данного класса? Учитывай окружение и поток (cross-file защиты, auth, noindex, "
    "шифрование, проверку владельца, egress данных). Если уязвимость РЕАЛЬНА — построй короткую "
    "attack_chain (2-5 шагов эксплуатации: точка входа -> поток -> сток -> воздействие).\n"
    "Ответ строго ОДИН JSON-объект и ничего больше: {{\"vuln\": true|false, \"severity\": "
    "\"critical|high|medium|low\", \"reason\": \"<кратко со ссылкой на код>\", "
    "\"attack_chain\": [\"шаг1\", \"шаг2\", ...]}}. Если vuln=false — attack_chain: []."
)

# Точный фильтр шума. УРОК (07-27): грубые токены test|sample|example|/security/ выкидывали
# РЕАЛЬНЫЕ уязвимости (напр. app/api/stripe/test/route.ts — утечка префикса живого Stripe-ключа).
# Поэтому категоризируем, и `/api/`-роут защищаем от «бритвы test» — реальный эндпоинт != фикстура.
# Репо, которое САМО является security-тулингом/датасетом (весь код = правила/сценарии/фикстуры,
# а не приложение-жертва). Ловим по имени + характерным каталогам rule/experiment/scenario.
_SCANNER = re.compile(
    r"(^|[-/])(pwn|scanner|pentest|redteam)\b"
    r"|njordscan|vibeship|secpriv|guardvibe|preflight|codeinspect|batou|semgrep|codeql|snyk"
    r"|(^|/)(experiments?|scenarios?|test[-_]?cases?)(/|$)", re.I)
# Вендоренная либа: уязвимость в чужом коде (скопирован в репо), не в коде автора → не наш класс.
_VENDORED = re.compile(
    r"(^|/)(node_modules|vendor|third[_-]?party|\.venv|site-packages|\.next)(/|$)"
    r"|langchain_(community|experimental)|(^|/)libs/(community|experimental)/", re.I)
_ENVT = re.compile(r"\.env[.\w-]*\.(example|sample|template|dist)$|\.env\.example$", re.I)
# HARD — сильная тест/фикстур-инфраструктура: срабатывает ДАЖЕ на api-роуте.
_HARD = re.compile(
    r"(^|/)(fixtures?|testdata|__mocks__|probes?|attacks?|fuzz_targets?)(/|$)"
    r"|\.(test|spec|vuln)\.[a-z0-9]+$|rule-cases|vuln-?cases|pycve|benchmarktest", re.I)
# SOFT — тест/demo-директории: применяем ТОЛЬКО если это НЕ реальный /api/-роут.
_SOFT = re.compile(
    r"(^|/)(tests?|__tests__|e2e|spec|test[_-]cases?|examples?|samples?|demos?|mocks?)(/|$)"
    r"|(^|[-/])(sample|samples|example|demo)$", re.I)


def is_noise(repo: str, file_path: str) -> str | None:
    """Категория шума (для лога) или None. `/api/`-роут не режется мягкими токенами."""
    repo_l, fp_l = repo.lower(), file_path.lower()
    p = f"{repo_l}/{fp_l}"
    if _SCANNER.search(p):
        return "scanner-repo"
    if _VENDORED.search(p):
        return "vendored-lib"
    if _ENVT.search(fp_l):
        return "env-template"      # .env.example = плейсхолдеры, не живые секреты
    if _HARD.search(p):
        return "fixture"
    if "/api/" not in p and _SOFT.search(p):
        return "test/demo-dir"     # реальные /api/-эндпоинты сюда НЕ попадают
    return None


def load_traces() -> list[dict]:
    recs, seen = [], set()
    for f in sorted(set(glob.glob(TRACE_GLOB))):
        for line in open(f, encoding="utf-8"):
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
            except Exception:
                continue
            if not r.get("bundle"):
                continue
            key = (r.get("repo"), r.get("file_path"), r.get("class"))
            if key in seen:  # дедуп по (repo,file,class) — линии A/B не задваивают
                continue
            seen.add(key)
            recs.append(r)
    return recs


def to_sft(r: dict) -> dict:
    cls = r.get("class", "")
    tgt = {
        "vuln": True,
        "severity": r.get("severity", ""),
        "reason": r.get("reason", ""),
        "attack_chain": r.get("attack_chain", []),
    }
    return {"messages": [
        {"role": "system", "content": SYS.format(cls=cls)},
        {"role": "user", "content": (r.get("bundle") or "")[:12000]},
        {"role": "assistant", "content": json.dumps(tgt, ensure_ascii=False)},
    ], "class": cls}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep-noise", action="store_true", help="НЕ фильтровать (аудит-режим)")
    ap.add_argument("--cap-per-class", type=int, default=0, help="0=без капа; иначе ограничить класс")
    ap.add_argument("--val-frac", type=float, default=0.15)
    args = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    random.seed(42)

    recs = load_traces()
    print(f"уникальных CONFIRMED-трейсов (repo,file,class): {len(recs)}")

    # === ШАГ-ФИЛЬТР ШУМА (явный, логируемый) ===
    clean, dropped = [], []
    for r in recs:
        mark = is_noise(r.get("repo", ""), r.get("file_path", ""))
        if mark and not args.keep_noise:
            dropped.append((r, mark))
        else:
            clean.append(r)
    if args.keep_noise:
        print("!! --keep-noise: фильтр ВЫКЛЮЧЕН (аудит), шум остаётся в корпусе")
    else:
        by_cls = collections.Counter(r.get("class") for r, _ in dropped)
        print(f"ФИЛЬТР убрал шум: {len(dropped)} | оставил чистых: {len(clean)}")
        print("  убрано по классам:", dict(by_cls.most_common()))
        for r, mark in dropped:
            print(f"    - [{mark}] {r.get('repo')}:{r.get('file_path')} ({r.get('class')})")

    # === опциональный кап на класс (гасит доминирование b2c) ===
    if args.cap_per_class > 0:
        cnt = collections.Counter()
        capped = []
        random.Random(7).shuffle(clean)
        for r in clean:
            c = r.get("class")
            if cnt[c] < args.cap_per_class:
                cnt[c] += 1
                capped.append(r)
        print(f"КАП {args.cap_per_class}/класс: {len(clean)} -> {len(capped)}")
        clean = capped

    # === стратифицированный по классу split ===
    by = collections.defaultdict(list)
    for r in clean:
        by[r.get("class")].append(r)
    train, val = [], []
    for c, grp in by.items():
        grp.sort(key=lambda r: hashlib.sha256(
            (str(r.get("repo")) + str(r.get("file_path"))).encode("utf-8", "replace")).hexdigest())
        nv = max(1, int(len(grp) * args.val_frac)) if len(grp) >= 4 else 0
        val += grp[:nv]
        train += grp[nv:]
    random.Random(5).shuffle(train)
    random.Random(5).shuffle(val)

    def dump(name, rows):
        with (OUT / name).open("w", encoding="utf-8") as f:
            for r in rows:
                ex = to_sft(r)
                f.write(json.dumps({"messages": ex["messages"]}, ensure_ascii=False) + "\n")

    dump("strateg_train.jsonl", train)
    dump("strateg_val.jsonl", val)

    print(f"\nTRAIN: {len(train)} | VAL: {len(val)}  -> {OUT}/strateg_[train|val].jsonl")
    print("чистых по классам (train+val):")
    for c, grp in sorted(by.items(), key=lambda x: -len(x[1])):
        floor = "  ✅floor" if len(grp) >= 40 else ""
        print(f"  {c:24} {len(grp)}{floor}")


if __name__ == "__main__":
    main()
