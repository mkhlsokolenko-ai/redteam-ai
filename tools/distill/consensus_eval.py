#!/usr/bin/env python3
"""
Red Team AI — консенсус-евал дистилляционного топлива для чистки датасета Гончей.

Идея юзера (2026-07-31): «сравнить согласие 2-х учителей + данные Верификатора,
чтобы выбросить отравленные пары». Три независимых судьи по одному sha(код):
  * Стратег-32B      (verdicts_strateg.jsonl,  поле vuln)
  * deepseek-chat    (verdicts_deepseek.jsonl, поле vuln)   ← декоррелир. от Qwen (§0.5)
  * Верификатор-8B   (candidates_verified / ds_verified, поле verifier_vuln)
  * Sonnet-4.6       (verdicts_sonnet.jsonl, поле vuln) — АРБИТР на 606 спорных
                     (disagree Стратег↔deepseek + ds_only_pos); ломает ничью с приоритетом:
                     POS => GOLD, NEG => HARDNEG (precision-топливо).

Соединяем по sha. Классифицируем КАЖДУЮ пару (код, класс) в тир:
  GOLD      — оба учителя POS и Верификатор POS (или verifier недоступен, но оба POS)
  SILVER    — ровно один учитель POS + Верификатор подтвердил (POS)
  HARDNEG   — оба учителя NEG (чистый негатив, топливо для precision, с капом)
  POISONED  — конфликт: учитель(я) POS, но Верификатор опроверг (NEG);
              ИЛИ учителя между собой не согласны и Верификатор не подтвердил.
POISONED-пары НЕ идут в трейн (это и есть «отравленные»).

Плюс наложение УРОКА 3 ПРОВАЛОВ ДИСТИЛЛЯЦИИ (bench v312p1/p2/ds): классы, где
дистилл-вливание роняло F1 (d4/d5/c3/b8), помечаются toxic_class=1 — их выкидываем
ЦЕЛИКОМ независимо от тира (per-class ablation-гейт). Победители (c5/d2/a5/c1/b5/b7)
и нейтральные — оставляем.

Выход:
  consensus_clean.jsonl     — KEEP-набор (GOLD+SILVER позитивы + HARDNEG), с полями tier/toxic
  consensus_poisoned.jsonl  — выброшенные пары с причиной
  печать сводки: матрица согласия учителей, тиры, per-class разбивка.
"""
from __future__ import annotations
import argparse, json
from collections import defaultdict
from pathlib import Path

# классы, где дистилл-вливание РОНЯЛО F1 (bench 3 попыток) → выкинуть целиком
TOXIC_CLASSES = {"d4_insecure_output", "d5_sysprompt_leak", "c3_cloud_misconfig", "b8_sandbox_escape"}
# классы-победители (дистилляция помогала) — для справки в сводке
WINNER_CLASSES = {"c5_public_share", "d2_ssrf", "a5_cmdi", "c1_embed_egress",
                  "b5_prompt_injection", "b7_agent_tools"}


def load_jsonl(p: Path):
    if not p.exists():
        return
    for line in open(p, encoding="utf-8"):
        line = line.strip()
        if line:
            yield json.loads(line)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default="data/distill")
    ap.add_argument("--out-clean", default="data/distill/consensus_clean.jsonl")
    ap.add_argument("--out-poison", default="data/distill/consensus_poisoned.jsonl")
    args = ap.parse_args()
    d = Path(args.dir)

    # 1) вердикты учителей по sha
    strateg = {r["sha"]: r for r in load_jsonl(d / "verdicts_strateg.jsonl")}
    deepseek = {r["sha"]: r for r in load_jsonl(d / "verdicts_deepseek.jsonl")}
    sonnet = {r["sha"]: r for r in load_jsonl(d / "verdicts_sonnet.jsonl")}  # арбитр (606)
    # 2) вердикты верификатора по sha (из двух verified-файлов)
    verifier = {}
    for fn in ("candidates_verified.jsonl", "ds_verified.jsonl"):
        for r in load_jsonl(d / fn):
            # если один sha проверен дважды — POS сильнее (не теряем подтверждение)
            v = bool(r.get("verifier_vuln"))
            verifier[r["sha"]] = verifier.get(r["sha"], False) or v

    all_sha = set(strateg) | set(deepseek)
    both = set(strateg) & set(deepseek)

    # запись метаданных пары (класс/репо/путь/код) — берём где есть код (verified), иначе из вердикта
    meta = {}
    for src in (strateg, deepseek):
        for sha, r in src.items():
            meta.setdefault(sha, {"weak_class": r.get("weak_class"), "repo": r.get("repo"),
                                  "file_path": r.get("file_path")})
    code_by_sha = {}
    for fn in ("candidates_verified.jsonl", "ds_verified.jsonl", "verdicts_sonnet.jsonl"):
        for r in load_jsonl(d / fn):
            if r.get("code"):
                code_by_sha[r["sha"]] = (r["code"], r.get("language"))

    # ---- матрица согласия учителей (на пересечении both) ----
    agree_m = {"both_pos": 0, "both_neg": 0, "disagree": 0}
    for sha in both:
        s = bool(strateg[sha]["vuln"]); dd = bool(deepseek[sha]["vuln"])
        if s and dd: agree_m["both_pos"] += 1
        elif not s and not dd: agree_m["both_neg"] += 1
        else: agree_m["disagree"] += 1

    # ---- тиризация каждого sha ----
    tiers = defaultdict(int)
    per_class = defaultdict(lambda: defaultdict(int))
    clean, poison = [], []
    for sha in all_sha:
        s = strateg.get(sha); dd = deepseek.get(sha)
        s_v = bool(s["vuln"]) if s else None
        d_v = bool(dd["vuln"]) if dd else None
        v_v = verifier.get(sha)  # True/False/None
        sn = sonnet.get(sha)
        sonnet_v = bool(sn["vuln"]) if sn else None   # арбитр на 606 (disagree+ds_only_pos)
        cls = meta[sha]["weak_class"]
        toxic = 1 if cls in TOXIC_CLASSES else 0
        npos = sum(1 for x in (s_v, d_v) if x is True)

        rec = {"sha": sha, "weak_class": cls, "toxic_class": toxic,
               "repo": meta[sha]["repo"], "file_path": meta[sha]["file_path"],
               "strateg_vuln": s_v, "deepseek_vuln": d_v, "verifier_vuln": v_v,
               "sonnet_vuln": sonnet_v}
        if sha in code_by_sha:
            rec["code"], rec["language"] = code_by_sha[sha]

        # решение — АРБИТР Sonnet имеет приоритет на своих 606 (decorrelation §0.5):
        # POS => GOLD (мульти-судья подтвердил), NEG => HARDNEG (precision-топливо).
        # Ничьей учителей больше нет — арбитр её ломает решительно.
        if sonnet_v is not None:
            rec["arbitrated"] = True
            if sonnet_v:
                tier = "GOLD"; rec["reason"] = "Sonnet-арбитр POS (ломает ничью учителей)"
                tiers["ARBITER_POS"] += 1
            else:
                tier = "HARDNEG"; rec["reason"] = "Sonnet-арбитр NEG → hard-negative (precision)"
                tiers["ARBITER_NEG"] += 1
        elif npos == 0:
            # оба (или единств. доступный) сказали NEG → hard-negative
            if s_v is False and d_v is False:
                tier = "HARDNEG"
            else:
                tier = "SKIP_UNLABELED"  # только один учитель и он NEG — не негатив-золото
        elif npos == 2:
            if v_v is False:
                tier = "POISONED"; rec["reason"] = "оба учителя POS, Верификатор опроверг"
            else:
                tier = "GOLD"      # оба POS (+ verifier POS или недоступен)
        else:  # ровно один учитель POS
            if v_v is True:
                tier = "SILVER"
            elif v_v is False:
                tier = "POISONED"; rec["reason"] = "1 учитель POS, Верификатор опроверг"
            else:
                tier = "POISONED"; rec["reason"] = "1 учитель POS, второй молчит/NEG, Верификатор не проверил"
        rec["tier"] = tier
        tiers[tier] += 1
        if tier in ("GOLD", "SILVER", "POISONED"):
            per_class[cls][tier] += 1

        if tier in ("GOLD", "SILVER", "HARDNEG"):
            # per-class ablation (решение юзера 31.07): в токсичном классе
            # ВЫКИДЫВАЕМ только SILVER (шумный одиночный учитель), но GOLD
            # (оба учителя + Верификатор согласны) СОХРАНЯЕМ — ставка на precision.
            if toxic and tier == "SILVER":
                rec["reason"] = f"toxic_class ({cls}) SILVER — per-class ablation-гейт (GOLD оставлен)"
                poison.append(rec)
                tiers["DROP_TOXIC_SILVER"] += 1
            else:
                clean.append(rec)
        elif tier == "POISONED":
            poison.append(rec)

    Path(args.out_clean).write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in clean) + "\n", encoding="utf-8")
    Path(args.out_poison).write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in poison) + "\n", encoding="utf-8")

    # ---- печать ----
    print("=" * 64)
    print(f"ВСЕГО уникальных sha: {len(all_sha)}  |  размечены ОБОИМИ учителями: {len(both)}")
    print(f"Только Стратег: {len(set(strateg)-set(deepseek))}  |  только deepseek: {len(set(deepseek)-set(strateg))}")
    print(f"Верификатор проверил sha: {len(verifier)} (POS={sum(verifier.values())})")
    print("-" * 64)
    print("СОГЛАСИЕ 2 УЧИТЕЛЕЙ (на пересечении):")
    tot = max(1, len(both))
    for k, v in agree_m.items():
        print(f"  {k:10s}: {v:5d}  ({100*v/tot:4.1f}%)")
    kappa_pos = agree_m["both_pos"]
    print(f"  → согласие(any) = {100*(agree_m['both_pos']+agree_m['both_neg'])/tot:.1f}%; both_pos={kappa_pos}")
    print("-" * 64)
    print("ТИРЫ (все sha):")
    for k in ("GOLD", "SILVER", "HARDNEG", "POISONED", "DROP_TOXIC", "SKIP_UNLABELED"):
        print(f"  {k:14s}: {tiers.get(k,0)}")
    print(f"  → из них АРБИТР Sonnet: POS={tiers.get('ARBITER_POS',0)} (→GOLD)  "
          f"NEG={tiers.get('ARBITER_NEG',0)} (→HARDNEG precision)")
    print(f"  → KEEP(clean)={len(clean)}   ВЫБРОШЕНО(poison+toxic)={len(poison)}")
    print("-" * 64)
    print("PER-CLASS (позитивные тиры; * toxic=выкидываем, + winner):")
    print(f"  {'класс':26s} {'GOLD':>5s} {'SILVER':>7s} {'POISON':>7s}  метка")
    for cls in sorted(per_class):
        g = per_class[cls].get("GOLD", 0); s = per_class[cls].get("SILVER", 0)
        p = per_class[cls].get("POISONED", 0)
        mark = "*TOXIC" if cls in TOXIC_CLASSES else ("+win" if cls in WINNER_CLASSES else "")
        print(f"  {cls:26s} {g:5d} {s:7d} {p:7d}  {mark}")
    print("=" * 64)
    print(f"[out] {args.out_clean}  ({len(clean)})")
    print(f"[out] {args.out_poison}  ({len(poison)})")


if __name__ == "__main__":
    main()
