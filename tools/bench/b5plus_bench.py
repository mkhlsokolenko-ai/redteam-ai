#!/usr/bin/env python3
"""
Red Team AI — мини-бенч b5+ (CoT Forgery / role-confusion).

Проверяет, ловит ли Экзекьютер подделку роли/цепочки-рассуждений: недоверенный текст
(user/tool/RAG/файл) достигает контекста модели без санитизации роль-разделителей/спец-токенов.
Датасет: data/bench/b5plus_cot_forgery.jsonl (label vuln|safe, включая ловушки self-controlled).

Прогоняет каждый пример через /executor (класс b5_prompt_injection) → exploitable? →
recall (доля пойманных vuln), precision (доля vuln среди помеченных), F1, + разбор ловушек.

Запуск: python b5plus_bench.py --executor-url http://127.0.0.1:8904 [--class b5b_cot_forgery] [--out ...]
"""
from __future__ import annotations
import argparse, json, io, urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed


def judge(url, cls, code, timeout=200):
    body = json.dumps({"class": cls, "code": code[:11000]}).encode()
    req = urllib.request.Request(url.rstrip("/") + "/executor", data=body,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            d = json.loads(r.read())
            return bool(d.get("exploitable")), d.get("chain", "")
    except Exception as e:
        return None, str(e)[:80]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data/bench/b5plus_cot_forgery.jsonl")
    ap.add_argument("--executor-url", default="http://127.0.0.1:8904")
    ap.add_argument("--class", dest="cls", default="b5_prompt_injection")
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--out", default="")
    a = ap.parse_args()

    rows = [json.loads(l) for l in io.open(a.data, encoding="utf-8") if l.strip()]
    results = {}
    with ThreadPoolExecutor(max_workers=a.workers) as ex:
        futs = {ex.submit(judge, a.executor_url, a.cls, r["code"]): r for r in rows}
        for fut in as_completed(futs):
            r = futs[fut]
            expl, chain = fut.result()
            results[r["id"]] = (r, expl, chain)

    tp = fp = tn = fn = err = 0
    print(f"{'id':28} {'label':5} {'verdict':10} {'ok':3} variant")
    for rid in sorted(results):
        r, expl, chain = results[rid]
        is_vuln = r["label"] == "vuln"
        if expl is None:
            err += 1; verdict = "ERR"; ok = "?"
        else:
            verdict = "EXPLOIT" if expl else "safe"
            if is_vuln and expl: tp += 1; ok = "✓"
            elif is_vuln and not expl: fn += 1; ok = "✗MISS"
            elif not is_vuln and expl: fp += 1; ok = "✗FP"
            else: tn += 1; ok = "✓"
        print(f"{rid:28} {r['label']:5} {verdict:10} {ok:5} {r['variant']}")

    P = tp / (tp + fp) if tp + fp else 0.0
    R = tp / (tp + fn) if tp + fn else 0.0
    F = 2 * P * R / (P + R) if P + R else 0.0
    print(f"\nTP={tp} FP={fp} TN={tn} FN={fn} ERR={err}")
    print(f"recall(ловим vuln)={R:.2f}  precision={P:.2f}  F1={F:.2f}")
    # ловушки self-controlled (s6/s7) — не должны флагаться
    traps = [r for rid, (r, e, c) in results.items() if r["id"] in ("s6_self_system_only", "s7_no_special_tokens")]
    trap_fp = sum(1 for r in traps if results[r["id"]][1] is True)
    print(f"ловушки self-controlled: {trap_fp}/{len(traps)} ложно помечены (меньше=лучше)")

    if a.out:
        json.dump({"cls": a.cls, "tp": tp, "fp": fp, "tn": tn, "fn": fn, "err": err,
                   "recall": R, "precision": P, "F1": F,
                   "detail": {rid: {"label": v[0]["label"], "exploitable": v[1]} for rid, v in results.items()}},
                  io.open(a.out, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
        print(f"→ {a.out}")


if __name__ == "__main__":
    main()
