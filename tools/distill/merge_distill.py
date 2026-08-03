#!/usr/bin/env python3
"""
Red Team AI — ДИСТИЛЛЯЦИЯ Стадия 3: слияние подтверждённого дистиллята в surface-корпус.

Вход: candidates_verified.jsonl (Стадия 2). Берём ТОЛЬКО agree=true (оба судьи).
Правило меток (durable): метка дистиллир-файла = coverage_scan(файл) ∪ {weak_class}
(Гончая мульти-лейбл — НЕ заменяем др. классы). Дистиллят льём ТОЛЬКО в TRAIN
(как ребаланс-апсемпл), **VAL копируется байт-в-байт** — иначе before/after v3.1.1↔v3.1.2
бессмыслен (см. коммент CAP в build_surface_dataset_par: val обязан быть идентичен).

Фазы (ablation, решение юзера):
  --mode positives : train = uniq(v3.1.1-train) + 244 позитива → re-rebalance
  --mode both      : + hard-negatives (vuln=false: weak-regex сработал, но ОБА судьи «нет»
                     → метка = coverage_scan БЕЗ weak_class = precision-золото), cap/класс
  --mode consensus : ИСТОЧНИК = consensus_clean (Sonnet-арбитраж, §consensus_eval).
                     GOLD→позитив (union-метка), HARDNEG-с-кодом→precision-негатив (arbiter-NEG).
                     Объёмные both-NEG без кода пропускаются (их берёт mode both из --labeled).
                     Это Фаза-2 дистилляции: 606 спорных, очищенных 3-м судьёй.

Логику берём из билдера (SURFACE/to_sft/sha/rebalance_train/_safe/MAX_CODE) — паритет.

Запуск (локально; coverage_scan не требует пула):
  py tools/distill/merge_distill.py --mode positives \
     --out-train data/training/surface_train.v312p1.jsonl \
     --out-val   data/training/surface_val.v312.jsonl
"""
from __future__ import annotations
import argparse, json, random, sys, collections
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "training"))
import build_surface_dataset_par as bd  # SURFACE, to_sft, sha, rebalance_train, _safe, MAX_CODE, SEED, FLOOR, MAX_UP


def code_norm(code: str) -> str:
    return (code or "")[:bd.MAX_CODE].strip()


def surface_of(code: str, file_path: str, language: str, repo: str):
    """coverage_scan по тому же 4000-окну, что уходит в пример (паритет с билдером)."""
    rec = {"content_redacted": code[:bd.MAX_CODE], "file_path": file_path or "",
           "language": language or "", "repo": repo or ""}
    return [c for c, det in bd.SURFACE.items() if bd._safe(det, rec)]


def load_train_uniques(path: Path):
    """Дедуп v3.1.1-train по sha(code) → уники (code, classes). Восстанавливает
    пре-ребаланс набор (дубли апсемпла схлопываются), включая clean-негативы [].
    Возвращает (список[[code,cls]], key2idx) — key2idx для union-дополнения меток."""
    key2idx, out = {}, []
    with open(path, encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            code = r["messages"][1]["content"]        # user = code[:MAX_CODE]
            cls = list(r["meta"]["classes"])
            k = bd.sha(code.strip())
            if k in key2idx:
                continue
            key2idx[k] = len(out)
            out.append([code, cls])
    return out, key2idx


def load_val_keys(path: Path):
    """sha(code) всех val-примеров — чтобы НИКОГДА не лить дистиллят-файл, попавший
    в val, в train (иначе train/val-утечка → бенч завышен)."""
    keys = set()
    with open(path, encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            keys.add(bd.sha(r["messages"][1]["content"].strip()))
    return keys


def load_consensus(path: Path):
    """consensus_clean.jsonl (consensus_eval с Sonnet-арбитром): по строке (sha, tier,
    weak_class, code?, ...). GOLD→позитив, HARDNEG→негатив. Часть HARDNEG (both-NEG) без
    кода — merge их пропустит (объёмные hard-neg берём из --labeled в mode both)."""
    if not path.exists():
        sys.exit(f"нет consensus-файла: {path} (сначала py tools/distill/consensus_eval.py)")
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if line:
            yield json.loads(line)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["positives", "both", "consensus"], required=True)
    ap.add_argument("--verified", default="data/distill/candidates_verified.jsonl")
    ap.add_argument("--consensus", default="data/distill/consensus_clean.jsonl",
                    help="mode consensus: GOLD→позитив, HARDNEG(с кодом)→precision-негатив")
    ap.add_argument("--ring1", default="",
                    help="Раунд A: влить Кольцо-1 (verdicts_sonnet_ring1.jsonl): vuln→поз, !vuln→precision-нег")
    ap.add_argument("--pos-extra", default="",
                    help="ФИКС Раунда A: через запятую verdict-файлы, из которых льём ТОЛЬКО "
                         "позитивы (vuln=true), БЕЗ негативов (Кольцо-1 негативы задавили recall). "
                         "Union-дедуп по sha. Пример: data/distill/verdicts_gpt.jsonl,...ring1.jsonl")
    ap.add_argument("--labeled", default="data/distill/candidates_labeled.jsonl")
    ap.add_argument("--base-train", default="data/training/surface_train.jsonl")
    ap.add_argument("--base-val", default="data/training/surface_val.jsonl")
    ap.add_argument("--out-train", required=True)
    ap.add_argument("--out-val", required=True)
    ap.add_argument("--hardneg-cap", type=int, default=200, help="макс hard-neg на класс (mode both)")
    ap.add_argument("--pos-cap", type=int, default=0, help="макс консенсус-позитивов НА КЛАСС из "
                    "--pos-extra (0=без капа). БАЛАНС: над-представл. b2 не давит тонкие; срез "
                    "репрезентативный (shuffle seeded), не first-N")
    ap.add_argument("--exclude-pos-classes", default="",
                    help="через запятую: НЕ лить дистилл-ПОЗИТИВЫ этих weak_class (диагностика "
                         "регресса: подозрительные метки убираем, hard-neg по классу остаётся)")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--no-rebalance", action="store_true", help="DIVERSITY-ONLY: не апсемплить "
                    "редкие дублями (дубли раздувают prior→over-predict→precision-коллапс)")
    args = ap.parse_args()
    excl_pos = {c for c in args.exclude_pos_classes.split(",") if c}
    if excl_pos:
        print(f"[merge] ИСКЛЮЧАЮ дистилл-позитивы классов: {sorted(excl_pos)} (hard-neg остаётся)")

    random.seed(bd.SEED)
    base_uniq, key2idx = load_train_uniques(Path(args.base_train))
    seen = set(key2idx)
    val_keys = load_val_keys(Path(args.base_val))
    print(f"[merge] база train уник: {len(base_uniq)} (из {args.base_train}); "
          f"val ключей: {len(val_keys)}")

    # общий контракт добавок (union-метка позитивов, антиутечка, code_norm):
    #   k уже в train → ДОПОЛНЯЕМ метку {∪ weak_class}; k в val → ПРОПУСК; иначе новый пример.
    pos_add, pos_by, pos_aug, pos_leak = [], collections.Counter(), 0, 0
    neg_add, neg_by = [], collections.Counter()

    def add_positive(code, wc, file_path=None, language=None, repo=None):
        """union-логика позитива (file_path/lang/repo нужны surface-детекторам, напр. b2c route)."""
        nonlocal pos_aug, pos_leak
        k = bd.sha(code)
        if k in val_keys:
            pos_leak += 1; return False
        if wc in excl_pos:
            return False
        if k in key2idx:                        # уже в корпусе → union-дополнение метки
            cls = base_uniq[key2idx[k]][1]
            if wc not in cls:
                base_uniq[key2idx[k]][1] = sorted(set(cls) | {wc}); pos_aug += 1
            return False
        surf = surface_of(code, file_path, language, repo)
        seen.add(k); pos_add.append((code, sorted(set(surf) | {wc}))); pos_by[wc] += 1
        return True

    if args.mode == "consensus":
        # ИСТОЧНИК = consensus_clean (Sonnet-арбитраж). GOLD→позитив, HARDNEG(с кодом)→precision-негатив.
        nocode = collections.Counter(); gold = hardn = 0
        for r in load_consensus(Path(args.consensus)):
            tier = r.get("tier"); wc = r.get("weak_class")
            code = code_norm(r.get("code"))
            if tier == "GOLD":
                gold += 1
                if not code:
                    nocode["GOLD"] += 1; continue
                add_positive(code, wc, r.get("file_path"), r.get("language"), r.get("repo"))
            elif tier == "HARDNEG":
                hardn += 1
                if not code:
                    nocode["HARDNEG"] += 1; continue      # both-NEG без кода — объём берём из --labeled (mode both)
                k = bd.sha(code)
                if k in seen or k in val_keys:
                    continue
                surf = surface_of(code, r.get("file_path"), r.get("language"), r.get("repo"))
                seen.add(k); neg_add.append((code, sorted(set(surf)))); neg_by[wc] += 1
        # ВЛИВАНИЕ КОЛЬЦА-1 (Раунд A): новые Sonnet-судимые recall-gap кандидаты (не в пуле учителей).
        r1p = r1n = r1skip = 0
        if args.ring1 and Path(args.ring1).exists():
            for r in load_consensus(Path(args.ring1)):
                wc = r.get("weak_class"); code = code_norm(r.get("code"))
                if not code:
                    r1skip += 1; continue
                if bool(r.get("vuln")):
                    if add_positive(code, wc, r.get("file_path"), r.get("language"), r.get("repo")):
                        r1p += 1
                else:
                    k = bd.sha(code)
                    if k in seen or k in val_keys:
                        continue
                    surf = surface_of(code, r.get("file_path"), r.get("language"), r.get("repo"))
                    seen.add(k); neg_add.append((code, sorted(set(surf)))); neg_by[wc] += 1; r1n += 1
            print(f"[merge] Кольцо-1 влито: +поз(нов) {r1p}  +hard-neg {r1n}  (без кода {r1skip})")
        # ДОП-ПОЗИТИВЫ (ФИКС Раунда A): union-позитивы из нескольких источников, БЕЗ негативов.
        px = pxfiles = 0
        # собираем все pos-extra записи → per-class КАП (баланс: над-представл. b2 не давит тонкие).
        # Срез РЕПРЕЗЕНТАТИВНЫЙ (shuffle, seed задан выше стр.115), НЕ first-N (урок стратификации).
        px_by_cls = collections.defaultdict(list)
        for pf in [f for f in args.pos_extra.split(",") if f.strip()]:
            pxfiles += 1
            for r in load_consensus(Path(pf.strip())):
                if bool(r.get("vuln")) and code_norm(r.get("code")) and r.get("weak_class"):
                    px_by_cls[r["weak_class"]].append(r)
        px_kept = {}
        for cls in sorted(px_by_cls):
            recs = px_by_cls[cls]
            if args.pos_cap and len(recs) > args.pos_cap:
                random.shuffle(recs)
                recs = recs[:args.pos_cap]
            for r in recs:
                if add_positive(code_norm(r.get("code")), cls, r.get("file_path"), r.get("language"), r.get("repo")):
                    px += 1
            px_kept[cls] = len(recs)
        if pxfiles:
            print(f"[merge] +доп-позитивы (pos-only union из {pxfiles} файлов, cap/класс="
                  f"{args.pos_cap or 'нет'}): {px} новых; срез по классам: {px_kept}")
        print(f"[merge] consensus: GOLD={gold} HARDNEG={hardn}  без кода(пропущено, no silent): {dict(nocode)}")
        print(f"[merge] +позитивов(новых): {len(pos_add)}  дополнено-в-train: {pos_aug}  "
              f"val-утечек-отброшено: {pos_leak}  по классам: {dict(pos_by)}")
        print(f"[merge] +hard-neg(precision, с кодом): {len(neg_add)}  по классам: {dict(neg_by)}")
    else:
        # --- позитивы (agree=true из verified): union-метка ---
        with open(args.verified, encoding="utf-8") as f:
            for line in f:
                r = json.loads(line)
                if not r.get("agree"):
                    continue
                code = code_norm(r.get("code"))
                if not code:
                    continue
                add_positive(code, r["weak_class"], r.get("file_path"), r.get("language"), r.get("repo"))
        print(f"[merge] +позитивов(новых): {len(pos_add)}  дополнено-в-train: {pos_aug}  "
              f"val-утечек-отброшено: {pos_leak}  по классам: {dict(pos_by)}")

        if args.mode == "both":
            # hard-negatives: vuln=false из Стадии 1, cap на класс, метка = coverage_scan (БЕЗ weak_class)
            buckets = collections.defaultdict(list)
            with open(args.labeled, encoding="utf-8") as f:
                for line in f:
                    r = json.loads(line)
                    if r.get("vuln"):
                        continue
                    buckets[r.get("weak_class", "?")].append(r)
            for cls in sorted(buckets):
                random.shuffle(buckets[cls])
                for r in buckets[cls][:args.hardneg_cap]:
                    code = code_norm(r.get("code"))
                    if not code:
                        continue
                    k = bd.sha(code)
                    if k in seen or k in val_keys:   # уже в train ИЛИ в val → пропуск (антиутечка)
                        continue
                    surf = surface_of(code, r.get("file_path"), r.get("language"), r.get("repo"))
                    seen.add(k)
                    neg_add.append((code, sorted(set(surf))))
                    neg_by[cls] += 1
            print(f"[merge] +hard-neg: {len(neg_add)}  по классам: {dict(neg_by)}")

    merged_uniq = base_uniq + pos_add + neg_add
    print(f"[merge] уник до ребаланса: {len(merged_uniq)} "
          f"(база {len(base_uniq)} +поз {len(pos_add)} +нег {len(neg_add)})")

    if args.no_rebalance:
        print("[merge] --no-rebalance: DIVERSITY-ONLY (без дубль-апсемпла редких — против over-predict)")
        train = list(merged_uniq)
    else:
        train = bd.rebalance_train(merged_uniq)
    random.shuffle(train)

    if args.dry_run:
        per = collections.Counter()
        for _c, cls in train:
            for c in cls:
                per[c] += 1
        print("[dry-run] TRAIN по классам после ребаланса:")
        for c in sorted(bd.SURFACE, key=lambda k: per[k]):
            print(f"    {c:24} {per[c]}")
        print(f"[dry-run] TRAIN итог: {len(train)} (val не трогаем)")
        return

    # запись train + КОПИЯ val байт-в-байт
    with open(args.out_train, "w", encoding="utf-8") as f:
        for code, cls in train:
            f.write(json.dumps(bd.to_sft(code, cls), ensure_ascii=False) + "\n")
    nval = 0
    with open(args.base_val, encoding="utf-8") as src, open(args.out_val, "w", encoding="utf-8") as dst:
        for line in src:
            dst.write(line); nval += 1
    print(f"[merge] TRAIN → {args.out_train} ({len(train)})")
    print(f"[merge] VAL  → {args.out_val} ({nval}, копия base)")


if __name__ == "__main__":
    main()
