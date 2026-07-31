#!/usr/bin/env python3
"""
Red Team AI — сборка 17-классового корпуса Верификатора (закрытие 6 пробелов, #28).

Гибрид-план (решение юзера 31.07):
  * a5/b3/c3  — из готового verified-топлива (candidates_verified + ds_verified):
                метка = вердикт УЧИТЕЛЯ (strateg_vuln = teacher), reason = verifier_reason.
                Выкидываем POISON (teacher POS ↔ Верификатор NEG = вероятный пере-флаг учителя).
  * b5/b8     — gold-PoC руками (data/training/verifier_gold_poc_b5b8.jsonl), однозначные,
                чтобы не тащить циркулярность AI-native меток.
  * b1        — домывается отдельно (пул пуст в verified) → в этот прогон НЕ входит.

База = существующие verifier_{train,val,test}.jsonl (11 классов) сохраняются как есть.
Новые примеры добавляются и детерминированно бьются на train/val/test (по sha).
Формат messages байт-совместим с train_verifier.py (system + '// класс-кандидат:' + assistant JSON).
"""
from __future__ import annotations
import argparse, hashlib, json, re
from collections import Counter, defaultdict
from pathlib import Path

GAP_CLASSIC = {"a5_cmdi", "b3_service_role_client", "c3_cloud_misconfig"}
VERIFIED = ["data/distill/candidates_verified.jsonl", "data/distill/ds_verified.jsonl"]
# gold-PoC руками: b5/b8 (позитивы+негативы) + safe-негативы для a5/b3/c3
# (verified даёт по этим классам ТОЛЬКО teacher-позитивы → без негативов Верификатор
#  научился бы всегда флагать класс; safe-негативы восстанавливают дискриминацию).
GOLD_FILES = ["data/training/verifier_gold_poc_b5b8.jsonl",
              "data/training/verifier_gold_neg_gap.jsonl"]


def load(p):
    return [json.loads(l) for l in open(p, encoding="utf-8") if l.strip()]


def sha8(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def sys_prompt(base_train) -> str:
    return base_train[0]["messages"][0]["content"]


def make_example(system, cls, repo, file_path, code, vuln, reason):
    user = f"// класс-кандидат: {cls}\n// ЦЕЛЕВОЙ ФАЙЛ: {repo}:{file_path}\n{code}"
    reason = (reason or "").strip()[:100]
    assistant = json.dumps({"vuln": bool(vuln), "reason": reason}, ensure_ascii=False)
    return {"messages": [
        {"role": "system", "content": system},
        {"role": "user", "content": user},
        {"role": "assistant", "content": assistant}]}


def split_of(sha: str) -> str:
    """Детерминированное 80/10/10 по последнему hex sha."""
    h = int(sha[-2:], 16) % 10
    return "train" if h < 8 else ("val" if h == 8 else "test")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cap-pos", type=int, default=55, help="кап позитивов на класс (баланс)")
    ap.add_argument("--src-dir", default="data/training")
    ap.add_argument("--out-suffix", default="17cls")
    args = ap.parse_args()
    sd = Path(args.src_dir)

    base = {s: load(sd / f"verifier_{s}.jsonl") for s in ("train", "val", "test")}
    system = sys_prompt(base["train"])

    # ---- собрать новые примеры ----
    new = []            # (split, example, cls, vuln)
    seen = set()
    stats = defaultdict(lambda: Counter())

    # a5/b3/c3 из verified
    dropped_poison = Counter()
    for fn in VERIFIED:
        for r in load(fn):
            cls = r.get("weak_class")
            if cls not in GAP_CLASSIC or not r.get("code") or not r.get("verifier_parsed"):
                continue
            teacher = bool(r.get("strateg_vuln"))
            verifier = bool(r.get("verifier_vuln"))
            # POISON: учитель POS, Верификатор опроверг → выкидываем (вероятный пере-флаг)
            if teacher and not verifier:
                dropped_poison[cls] += 1
                continue
            sha = r["sha"]
            if sha in seen:
                continue
            seen.add(sha)
            ex = make_example(system, cls, r.get("repo", ""), r.get("file_path", ""),
                              r["code"], teacher, r.get("verifier_reason", ""))
            new.append((split_of(sha), ex, cls, teacher))

    # кап позитивов на класс (негативы редки — берём все)
    capped, per_pos = [], Counter()
    for split, ex, cls, vuln in new:
        if vuln:
            if per_pos[cls] >= args.cap_pos:
                continue
            per_pos[cls] += 1
        capped.append((split, ex, cls, vuln))
    new = capped

    # gold-PoC руками (b5/b8 pos+neg, a5/b3/c3 safe-негативы) — все
    for gf in GOLD_FILES:
        for r in load(gf):
            cls = r["weak_class"]
            code = r["code"]
            sha = sha8(code)
            if sha in seen:
                continue
            seen.add(sha)
            ex = make_example(system, cls, r.get("repo", ""), r.get("file_path", ""),
                              code, r["vuln"], r.get("reason", ""))
            new.append((split_of(sha), ex, cls, bool(r["vuln"])))

    # ---- слить с базой и записать ----
    out = {s: list(base[s]) for s in base}
    for split, ex, cls, vuln in new:
        out[split].append(ex)
        stats[cls][("pos" if vuln else "neg")] += 1
        stats[cls][split] += 1

    for s in ("train", "val", "test"):
        p = sd / f"verifier_{s}.{args.out_suffix}.jsonl"
        with open(p, "w", encoding="utf-8") as fo:
            for ex in out[s]:
                fo.write(json.dumps(ex, ensure_ascii=False) + "\n")
        print(f"[out] {p}  ({len(out[s])} = база {len(base[s])} + новые {len(out[s])-len(base[s])})")

    print("-" * 60)
    print("НОВЫЕ примеры по классам (pos/neg | train/val/test):")
    for cls in sorted(stats):
        c = stats[cls]
        print(f"  {cls:26s} pos={c['pos']:3d} neg={c['neg']:3d} | "
              f"tr={c['train']:3d} va={c['val']:2d} te={c['test']:2d}")
    if dropped_poison:
        print(f"выброшено POISON (teacher POS↔verifier NEG): {dict(dropped_poison)}")
    print(f"ИТОГО новых: {len(new)}  (b1_missing_rls НЕ входит — домыть отдельно)")


if __name__ == "__main__":
    main()
