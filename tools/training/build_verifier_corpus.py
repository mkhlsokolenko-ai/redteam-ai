#!/usr/bin/env python3
"""
Red Team AI — сбор обучающего корпуса Qwen-8B-верификатора (gold-anchored баланс).

Стратегия (утв. пользователем): формат вердикта учим на ОБЪЕКТИВНЫХ метках (Слой 1,
execution-verified), реальную структуру кода добавляем БЕЗ перекоса в safe (Слой 2:
все vuln + равное число safe). Анти-коллапс: gold — от исполнения, не от мнения.

Слой 1 (gold): код gen-апов (tools/executor/sandbox/gen/<name>/app.py) + метка из
             verified_poc.jsonl (execution-verified).
Слой 2 (real): bundle_text из layer2_bundles.jsonl (deepseek-provisional) — все vuln +
             сэмпл safe до баланса.

Формат SFT (messages): system=инструкция верификатора, user=код/bundle,
assistant=JSON {"vuln": bool, "reason": str}.

Выход: data/training/verifier_train.jsonl + verifier_val.jsonl
Запуск: py tools/training/build_verifier_corpus.py
"""
from __future__ import annotations
import json, random
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GEN = ROOT / "tools" / "executor" / "sandbox" / "gen"
POC = ROOT / "data" / "labeled" / "verified_poc.jsonl"
L2 = ROOT / "data" / "labeled" / "layer2_bundles.jsonl"
OUT_DIR = ROOT / "data" / "training"

SYSTEM = (
    "Ты — верификатор уязвимостей. Тебе дают код (иногда со звеньями потока данных и "
    "окружением). Определи, есть ли РЕАЛЬНАЯ уязвимость указанного типа, учитывая контекст "
    "(cross-file защиты, auth, noindex, шифрование, проверку владельца, egress данных). "
    "ФОРМАТ ОТВЕТА: ровно ОДИН валидный JSON-объект и НИЧЕГО больше. Начни с символа '{', "
    "поле \"vuln\" (true|false) ПЕРВЫМ, затем \"reason\" (максимум 100 символов). "
    "Без markdown, без ```, без текста вне JSON. Пример: {\"vuln\": true, \"reason\": \"...\"}"
)


# напоминание в КОНЦЕ user (после обрезки длинного bundle это последнее, что видит
# модель перед генерацией -> не продолжает код, а отвечает JSON). Фикс unparsed 26%.
TAIL = ("\n\n=== ЗАДАЧА ===\nНа основе кода выше ответь РОВНО одним JSON-объектом "
        "и ничем больше: {\"vuln\": true|false, \"reason\": \"<кратко>\"}")


def sft(user: str, vuln: bool, reason: str, meta: dict) -> dict:
    # reason коротко (≤120) — модель учится краткому выводу -> не упирается в лимит токенов
    return {"messages": [
        {"role": "system", "content": SYSTEM},
        {"role": "user", "content": user[:8000] + TAIL},
        {"role": "assistant", "content": json.dumps(
            {"vuln": vuln, "reason": reason[:120]}, ensure_ascii=False)},
    ], **meta}


def layer1() -> list[dict]:
    out = []
    poc = {}
    for l in POC.open(encoding="utf-8"):
        l = l.strip()
        if not l:
            continue
        r = json.loads(l)
        poc[r["repo"]] = r
    for r in poc.values():
        # код gen-апа: repo=synthetic-sandbox/<name>, file=gen/<name>/app.py
        name = r["repo"].split("/", 1)[-1]
        appf = GEN / name / "app.py"
        if not appf.exists():
            continue
        code = f"// класс-кандидат: {r['class']}\n" + appf.read_text(encoding="utf-8")
        out.append(sft(code, r["label"] == "vulnerable", r.get("justification", ""),
                       {"src": "layer1-gold", "class": r["class"], "label": r["label"]}))
    return out


def layer2(n_safe_cap: int) -> list[dict]:
    vuln, safe = [], []
    for l in L2.open(encoding="utf-8"):
        l = l.strip()
        if not l:
            continue
        r = json.loads(l)
        user = f"// класс-кандидат: {r['class']}\n" + r.get("bundle_text", "")
        ex = sft(user, r["label"] == "vulnerable", r.get("justification", ""),
                 {"src": "layer2-provisional", "class": r["class"], "label": r["label"]})
        (vuln if r["label"] == "vulnerable" else safe).append(ex)
    random.Random(11).shuffle(safe)
    return vuln + safe[:n_safe_cap]


def strat_split(items, frac, seed):
    """Стратифицированный по label отбор доли frac -> (picked, rest)."""
    by = {"vulnerable": [], "safe": []}
    for d in items:
        by[d["label"]].append(d)
    picked, rest = [], []
    for lbl, its in by.items():
        its = list(its)
        random.Random(seed).shuffle(its)
        k = max(1, int(len(its) * frac))
        picked += its[:k]; rest += its[k:]
    return picked, rest


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    l1 = layer1()
    n_vuln_l2 = sum(1 for l in L2.open(encoding="utf-8")
                    if l.strip() and json.loads(l)["label"] == "vulnerable")
    l2 = layer2(n_safe_cap=n_vuln_l2 + 5)  # safe ~= vuln (лёгкий перевес)

    # РЫЧАГ 3: held-out ТЕСТ = ТОЛЬКО реальные (Слой 2), 25%, никогда в train/val.
    # Честная оценка генерализации на боевом распределении (не на синтетике).
    test, l2_rest = strat_split(l2, 0.25, seed=13)
    data = l1 + l2_rest            # train/val = синтетик-gold + остаток реальных
    train, val = [], []
    tr, va = strat_split(data, 0.15, seed=5)  # va=15% в val, tr=остаток
    val, train = tr, va
    random.Random(5).shuffle(train); random.Random(5).shuffle(val); random.Random(5).shuffle(test)

    def dump(name, rows):
        (OUT_DIR / name).write_text(
            "\n".join(json.dumps({"messages": d["messages"]}, ensure_ascii=False) for d in rows),
            encoding="utf-8")
    dump("verifier_train.jsonl", train)
    dump("verifier_val.jsonl", val)
    dump("verifier_test.jsonl", test)

    def stat(rows):
        v = sum(1 for d in rows if d["label"] == "vulnerable")
        s1 = sum(1 for d in rows if d["src"] == "layer1-gold")
        return f"{len(rows)} (vuln={v}, safe={len(rows)-v}; L1-gold={s1}, L2-real={len(rows)-s1})"
    print(f"Слой1 gold: {len(l1)}  Слой2 (баланс): {len(l2)}")
    print(f"train: {stat(train)}")
    print(f"val:   {stat(val)}")
    print(f"test (held-out, ТОЛЬКО реальные): {stat(test)}")
    print(f"-> {OUT_DIR}/verifier_[train|val|test].jsonl")


if __name__ == "__main__":
    main()
