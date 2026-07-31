#!/usr/bin/env python3
"""
Red Team AI — Кольцо-1 отбор: recall-gap mining v2 по СЛЕПЫМ ЗОНАМ улучшенной 7B.

КОНТЕКСТ (2026-07-31, план юзера): Кольцо-0 = 606 (disagree+ds_only_pos) уже у Sonnet.
Если per-class гейт после 7B покажет остаточный дефицит recall — усиливаемся НЕ сырой
подозрительностью (ось deepseek почти исчерпана: 387 POS на 22566), а active-learning
по слепым зонам самой модели.

Честного prob≈0.5 Гончая не выдаёт (decode = дискретный class-set, не sigmoid). Поэтому
uncertainty-прокси = МОДЕЛЬНЫЙ FALSE-NEGATIVE: детектор флагнул класс C, но 7B этот C
НЕ предсказала. Это ровно hard-recall кейсы, которых модели не хватает → максимум
information-gain на метку Sonnet. Тянем ТОЛЬКО по классам-дефицитам (v7b.json recall<гейт),
не глобально — чтобы не топить общие классы, где 7B уже сильна.

Входы:
  --v7b   bench_hound-JSON 7B (per_class[C]["R"] = recall) → дефицит-классы
  --preds 7B-предсказания по пулу: jsonl {sha, pred:[classes]} (decode-проход на V7B_DONE)
  --pool  candidates_distill.jsonl {sha,file_path,weak_class,repo,language,code}
  --exclude  файлы уже-осуждённых sha (verdicts_*) — не переплачиваем Sonnet повторно

Выход: ring1_target.jsonl (схема sonnet_label): {sha,file_path,weak_class,code,repo,language,src}
       src = "ring1_fn" (model false-negative на дефицит-классе)

Без --preds (7B ещё не скорил пул) — DRY-режим: печатает дефицит-классы и сколько
кандидатов есть по каждому, БЕЗ FN-фильтра (для предпросмотра объёма). Реальный прогон
требует --preds.

ВАЖНО про --pool: candidates_distill.jsonl = ровно 22566 УЖЕ-осуждённых → после exclude
пусто (проверено DRY). Источник Кольца-1 = СВЕЖИЙ широкий прогон select_candidates по
дефицит-классам из сырья data/scraped (там 343k, weak_class ставит детектор). RUNBOOK@V7B_DONE:
  1) bench_hound → data/bench/v7b.json                       (дефицит-классы)
  2) py select_candidates.py --cap-hungry 8000 ... → data/distill/candidates_ring1.jsonl
  3) 7B decode по candidates_ring1 → data/distill/preds_7b.jsonl {sha,pred:[...]}
  4) py select_ring1.py --v7b ... --preds ... --pool candidates_ring1.jsonl → ring1_target
  5) sonnet_label по ring1_target → verdicts_sonnet (resume, дописывает) → consensus_eval
"""
from __future__ import annotations
import argparse, json, sys
from collections import Counter, defaultdict
from pathlib import Path

# аварийный дефолт, если v7b.json недоступен: тонкие классы Гончей (bench_hound.THIN + голодные)
THIN_FALLBACK = {"c3_cloud_misconfig", "b8_sandbox_escape", "d4_insecure_output"}


def load_jsonl(p: Path):
    if not p or not Path(p).exists():
        return
    for line in open(p, encoding="utf-8"):
        line = line.strip()
        if line:
            try:
                yield json.loads(line)
            except Exception:
                continue


def deficit_classes(v7b_path: str, gate: float):
    if not v7b_path or not Path(v7b_path).exists():
        print(f"[ring1] v7b.json нет — дефицит=THIN_FALLBACK {sorted(THIN_FALLBACK)}", file=sys.stderr)
        return set(THIN_FALLBACK), {}
    d = json.load(open(v7b_path, encoding="utf-8"))
    per = d.get("per_class", {})
    rec = {c: per[c].get("R", 0.0) for c in per}
    deficit = {c for c, r in rec.items() if r < gate}
    print(f"[ring1] 7B recall<{gate} → дефицит-классы ({len(deficit)}): "
          f"{sorted(deficit)}", file=sys.stderr)
    return deficit, rec


def load_excluded(paths):
    done = set()
    for p in paths or []:
        for r in load_jsonl(Path(p)):
            if r.get("sha"):
                done.add(r["sha"])
    return done


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--v7b", default="data/bench/v7b.json")
    ap.add_argument("--preds", default="", help="jsonl {sha,pred:[...]} — 7B по пулу")
    ap.add_argument("--pool", default="data/distill/candidates_ring1.jsonl",
                    help="СВЕЖИЙ select_candidates по дефициту (НЕ candidates_distill — тот исчерпан)")
    ap.add_argument("--out", default="data/distill/ring1_target.jsonl")
    ap.add_argument("--recall-gate", type=float, default=0.5)
    ap.add_argument("--classes", default="",
                    help="явный список дефицит-классов через запятую (override v7b; для "
                         "Кольца-1-lite без GPU, когда база занята тренью)")
    ap.add_argument("--cap", type=int, default=400, help="кап на класс (баланс)")
    ap.add_argument("--exclude", nargs="*", default=[
        "data/distill/verdicts_strateg.jsonl",
        "data/distill/verdicts_deepseek.jsonl",
        "data/distill/verdicts_sonnet.jsonl"])
    args = ap.parse_args()

    if args.classes:
        deficit = {c for c in args.classes.split(",") if c}; rec = {}
        print(f"[ring1] дефицит ПЕРЕОПРЕДЕЛЁН вручную ({len(deficit)}): {sorted(deficit)}", file=sys.stderr)
    else:
        deficit, rec = deficit_classes(args.v7b, args.recall_gate)
    if not deficit:
        print("[ring1] дефицит-классов нет (7B закрыла recall) — Кольцо-1 не нужно.", file=sys.stderr)
        Path(args.out).write_text("", encoding="utf-8")
        return

    # 7B-предсказания по пулу: sha -> set(pred). Отсутствие => FN-фильтр невозможен (DRY).
    preds = {}
    for r in load_jsonl(Path(args.preds)) if args.preds else []:
        if r.get("sha"):
            preds[r["sha"]] = set(r.get("pred", []))
    dry = not preds
    if dry:
        print("[ring1] --preds пуст → DRY (без FN-фильтра): только объём по дефициту.", file=sys.stderr)

    excluded = load_excluded(args.exclude)
    print(f"[ring1] исключаем уже-осуждённых sha: {len(excluded)}", file=sys.stderr)

    kept = []
    per_cls = Counter()
    avail = Counter()      # доступно по дефициту (до капа/FN)
    dropped_cap = Counter()
    for r in load_jsonl(Path(args.pool)):
        cls = r.get("weak_class")
        if cls not in deficit or not r.get("code"):
            continue
        sha = r.get("sha")
        if not sha or sha in excluded:
            continue
        avail[cls] += 1
        # FN-фильтр: модель НЕ предсказала этот класс на данном sha
        if not dry:
            if sha not in preds:      # 7B не скорила sha — пропускаем (не знаем FN)
                continue
            if cls in preds[sha]:     # модель УЖЕ ловит класс здесь — не hard-recall
                continue
        if per_cls[cls] >= args.cap:
            dropped_cap[cls] += 1
            continue
        per_cls[cls] += 1
        kept.append({"sha": sha, "file_path": r.get("file_path", ""),
                     "weak_class": cls, "code": r["code"], "repo": r.get("repo", ""),
                     "language": r.get("language", ""), "src": "ring1_fn"})

    Path(args.out).write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in kept) + ("\n" if kept else ""),
        encoding="utf-8")

    print("-" * 60, file=sys.stderr)
    print(f"{'класс':26s} {'recall7B':>8s} {'доступно':>9s} {'взято':>6s} {'откап':>6s}", file=sys.stderr)
    for cls in sorted(deficit):
        print(f"{cls:26s} {rec.get(cls, float('nan')):8.3f} {avail[cls]:9d} "
              f"{per_cls[cls]:6d} {dropped_cap[cls]:6d}", file=sys.stderr)
    print("-" * 60, file=sys.stderr)
    if dropped_cap:
        print(f"[ring1] КАП урезал: {dict(dropped_cap)} (no silent cap — доступно больше)", file=sys.stderr)
    print(f"[ring1] {'DRY (объём)' if dry else 'ОТОБРАНО в Кольцо-1'}: {len(kept)}  → {args.out}",
          file=sys.stderr)
    if dry:
        print("[ring1] это ПОТОЛОК до FN-фильтра; после --preds число упадёт до реальных FN.", file=sys.stderr)


if __name__ == "__main__":
    main()
