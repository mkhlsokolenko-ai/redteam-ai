#!/usr/bin/env python3
"""
Red Team AI — измерение ДЕКОРРЕЛЯЦИИ (независимости ошибок).

Зачем: каскад Гончая→Стратег→Верификатор превосходит одиночную модель ТОЛЬКО если
ошибки стадий независимы. Ученик ≤ учитель (0.59), но ДЕКОРРЕЛИРОВАННЫЙ ансамбль > учитель.
Это единственный путь к 0.6+. Но диверсифицировать вслепую нельзя — сначала ИЗМЕРИТЬ.

Метрика независимости (для пары A,B):
  lift = P(B ошибся | A ошибся) / P(B ошибся)
   ~1.0  → ошибки НЕЗАВИСИМЫ (каскад работает, ансамбль превзойдёт компонент)
   >>1   → КОРРЕЛИРОВАНЫ (общие слепые зоны, каскад не поможет — нужна диверсификация)
  + phi (корреляция ошибок), + доля совместных ошибок.

ДВА РЕЖИМА:
  --stages  : item-level (НАСТОЯЩЕЕ измерение стадий). Вход = ≥2 файла пер-item предсказаний
              {key,cls,vuln} + truth-файл {key,cls,vuln_true}. Требует ПАРАЛЛЕЛЬНЫХ прогонов
              стадий по одному сету (GPU: decode_stage.py по held-out). Воронка НЕ годится.
  --models  : class-level ПРОКСИ (CPU-сейчас). Вход = data/bench/models/*.json (per_class).
              Корреляция пер-класс recall между УЧИТЕЛЯМИ — informs «разные учителя на стадии»
              (если Sonnet/GPT слабы в ОДНИХ классах → дистилл из них не декоррелирует).

Запуск:
  py tools/bench/stage_decorrelation.py --models data/bench/models
  py tools/bench/stage_decorrelation.py --stages A=preds_hound.jsonl B=preds_strateg.jsonl \
     C=preds_verifier.jsonl --truth heldout_keyed.jsonl
"""
from __future__ import annotations
import argparse, glob, json, os, sys, itertools
from pathlib import Path


def load_preds(path):
    """{ (key,cls): bool(vuln) }"""
    d = {}
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if not line:
            continue
        r = json.loads(line)
        k = r.get("key") or r.get("sha") or r.get("content_sha256", "")
        c = r.get("cls") or r.get("weak_class", "")
        if k:
            d[(k, c)] = bool(r.get("vuln", r.get("vuln_true")))
    return d


def pair_stats(errA, errB, keys):
    """errX: dict key->bool(ошибся). keys: общие. -> (lift, phi, joint, pA, pB)."""
    n = len(keys)
    a = sum(errA[k] for k in keys); b = sum(errB[k] for k in keys)
    both = sum(errA[k] and errB[k] for k in keys)
    pA, pB = a / n, b / n
    # P(B err | A err) / P(B err)
    pB_given_A = (both / a) if a else 0.0
    lift = (pB_given_A / pB) if pB else float("nan")
    # phi (корреляция бинарных ошибок)
    import math
    a1b1 = both; a1b0 = a - both; a0b1 = b - both; a0b0 = n - a - b + both
    num = a1b1 * a0b0 - a1b0 * a0b1
    den = math.sqrt((a1b1 + a1b0) * (a0b1 + a0b0) * (a1b1 + a0b1) * (a1b0 + a0b0)) or 1
    phi = num / den
    return lift, phi, both, pA, pB


def mode_stages(args):
    named = {}
    for tok in args.stages:
        name, path = tok.split("=", 1)
        named[name] = load_preds(path)
    truth = load_preds(args.truth)
    print(f"[stages] моделей: {list(named)}  truth-элементов: {len(truth)}")
    # ошибка = pred != truth, на пересечении с truth
    errs = {}
    for name, pr in named.items():
        common = set(pr) & set(truth)
        errs[name] = {k: (pr[k] != truth[k]) for k in common}
        e = sum(errs[name].values())
        print(f"  {name:10s} судимо {len(common):4d}  ошибок {e:4d}  err-rate {e/max(1,len(common)):.3f}")
    print("-" * 60)
    print("ПАРНАЯ НЕЗАВИСИМОСТЬ (lift~1 хорошо, >>1 коррелир.):")
    for A, B in itertools.combinations(named, 2):
        keys = set(errs[A]) & set(errs[B])
        if len(keys) < 5:
            print(f"  {A}×{B}: мало общих ({len(keys)})"); continue
        lift, phi, both, pA, pB = pair_stats(errs[A], errs[B], keys)
        verdict = "НЕЗАВИСИМЫ" if lift < 1.3 else ("умер.корр" if lift < 2 else "СИЛЬНО КОРРЕЛИР")
        print(f"  {A}×{B} (общих {len(keys)}): lift={lift:.2f} phi={phi:+.2f} "
              f"совм.ошибок={both} → {verdict}")
    print("\nЧитать: lift≈1 → каскад ансамблирует (система > стадии). lift>2 → общие слепые "
          "зоны, диверсифицировать (разные учителя/входы/objective).")


def mode_models(args):
    """Прокси: корреляция пер-класс recall между моделями-учителями."""
    import math
    models = {}
    for p in sorted(glob.glob(os.path.join(args.models, "*.json"))):
        try:
            d = json.load(open(p, encoding="utf-8"))
        except Exception:
            continue
        pc = d.get("per_class")
        if not pc:
            continue
        tag = d.get("tag", Path(p).stem)
        models[tag] = {c: (v.get("R", 0.0) if isinstance(v, dict) else 0.0) for c, v in pc.items()}
    classes = sorted(set().union(*[set(m) for m in models.values()])) if models else []
    print(f"[models-proxy] моделей: {list(models)}  классов: {len(classes)}")

    def corr(x, y):
        n = len(x)
        mx, my = sum(x) / n, sum(y) / n
        num = sum((a - mx) * (b - my) for a, b in zip(x, y))
        den = math.sqrt(sum((a - mx) ** 2 for a in x) * sum((b - my) ** 2 for b in y)) or 1
        return num / den

    print("КОРРЕЛЯЦИЯ пер-класс recall между учителями (высокая → общие слепые зоны):")
    tags = list(models)
    for A, B in itertools.combinations(tags, 2):
        x = [models[A].get(c, 0.0) for c in classes]
        y = [models[B].get(c, 0.0) for c in classes]
        r = corr(x, y)
        note = "ОБЩИЕ зоны (плохо для декорр)" if r > 0.7 else ("умеренно" if r > 0.4 else "РАЗНЫЕ зоны (декорр!)")
        print(f"  {A:14s}×{B:14s}: r={r:+.2f}  {note}")
    print("\nЧитать: низкая r между двумя моделями → у них РАЗНЫЕ слепые зоны → дистилл стадий "
          "из НИХ даст декорреляцию. Высокая r → одинаковые ошибки, стадии будут коррелировать.")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stages", nargs="*", help="name=preds.jsonl (item-level, настоящее)")
    ap.add_argument("--truth", help="truth {key,cls,vuln} для --stages")
    ap.add_argument("--models", help="каталог bench-джейсонов (class-level прокси)")
    args = ap.parse_args()
    if args.stages and args.truth:
        mode_stages(args)
    elif args.models:
        mode_models(args)
    else:
        sys.exit("нужен --stages ... --truth ...  ИЛИ  --models <dir>")


if __name__ == "__main__":
    main()
