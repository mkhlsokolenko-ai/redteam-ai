#!/usr/bin/env python3
"""Чистый корпус (train_balanced positives + provenance negatives) → surface SFT-формат
{messages:[system,user,assistant], meta:{classes}}. Заменяет старый шумный surface_train (13755).

Выход: data/training/surface_clean_train.jsonl + surface_clean_val.jsonl (стратиф. 92/8).
Запуск: python tools/training/build_surface_from_clean.py
"""
import json, sys, glob, collections, hashlib

sys.stdout.reconfigure(encoding="utf-8") if hasattr(sys.stdout, "reconfigure") else None
SYSTEM = ('Ты — детектор ПОВЕРХНОСТИ уязвимостей в vibe-coded коде. По фрагменту определи, какие '
          'классы уязвимой поверхности в нём присутствуют (не обязательно эксплуатируемые — это решит '
          'другой агент). Ответ строго JSON: {"classes": [<список class_id или пусто>]}.')
ALIAS = {"langchain-dangerous-exec-python": "a5_cmdi", "agent-unbounded-loop-python": None}  # None=дроп


def rec(code, classes):
    return {"messages": [{"role": "system", "content": SYSTEM},
                         {"role": "user", "content": code},
                         {"role": "assistant", "content": json.dumps({"classes": classes}, ensure_ascii=False)}],
            "meta": {"classes": classes}}


def main():
    seen = set()
    pos = []
    for l in open("data/train/train_balanced.jsonl", encoding="utf-8"):
        d = json.loads(l)
        cls = ALIAS.get(d["cls"], d["cls"])
        if cls is None:
            continue
        h = hashlib.sha1(d["code"].strip().encode("utf-8", "ignore")).hexdigest()
        if h in seen:
            continue
        seen.add(h)
        pos.append(rec(d["code"], [cls]))

    neg = []
    for f in glob.glob("data/provenance/*_seeds.jsonl"):
        for l in open(f, encoding="utf-8"):
            try:
                d = json.loads(l)
            except Exception:
                continue
            if d.get("label") != "neg":
                continue
            h = hashlib.sha1(d["code"].strip().encode("utf-8", "ignore")).hexdigest()
            if h in seen or len(d["code"].strip()) < 20:
                continue
            seen.add(h)
            neg.append(rec(d["code"], []))

    # стратиф. сплит 92/8 по классу (val репрезентативен)
    bycls = collections.defaultdict(list)
    for r in pos:
        bycls[r["meta"]["classes"][0]].append(r)
    bycls["__neg__"] = neg
    train, val = [], []
    for cls, rows in bycls.items():
        k = max(1, round(len(rows) * 0.08))
        val += rows[:k]
        train += rows[k:]

    for name, rows in [("surface_clean_train", train), ("surface_clean_val", val)]:
        with open(f"data/training/{name}.jsonl", "w", encoding="utf-8") as o:
            for r in rows:
                o.write(json.dumps(r, ensure_ascii=False) + "\n")

    print(f"позитивов {len(pos)} (уник), негативов {len(neg)}")
    print(f"train {len(train)} | val {len(val)}")
    pc = collections.Counter(r["meta"]["classes"][0] if r["meta"]["classes"] else "__neg__" for r in train)
    for c, n in pc.most_common():
        print(f"  {c:24s} {n}")


if __name__ == "__main__":
    main()
