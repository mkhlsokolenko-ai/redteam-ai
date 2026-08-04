#!/usr/bin/env python3
"""Экзекьютер на ВСЁМ held-out (ground-truth): судит каждый сниппет против weak_class
в exploit-construction фрейминге («построй атаку»), скор P/R/F1 vs gold. Сравнимо с binary-судьями
(minibench_*) и sonnet46 (binary-Sonnet). Цель: устойчивая precision-цифра Экзекьютер-фрейминга.
CAVEAT: held-out частично synthetic-gold → precision может быть завышен vs реальные репо."""
import argparse, json, os, re, sys, time, urllib.request, collections
from concurrent.futures import ThreadPoolExecutor, as_completed

SYS_EXEC = (
    "Ты — Экзекьютер: red-team эксплойт-инженер. Дают код + класс-кандидат уязвимости. ПОСТРОЙ конкретную "
    "атаку, НЕ просто оцени. Определи: (1) точку недоверенного/внешнего ввода; (2) путь ввод→опасный sink; "
    "(3) какие guard'ы ОТСУТСТВУЮТ (auth/tenant/sanitizer/ownership). ЭКСПЛУАТИРУЕМО только если строится "
    "РАБОЧАЯ атака с учётом контекста. НЕ эксплуатируемо если: ввод не пользовательский, ИЛИ guard есть, "
    "ИЛИ library/demo/local-данные. Ответь РОВНО одним JSON: {{\"exploitable\": true|false, "
    "\"chain\": \"<кратко>\"}}. Класс-кандидат: {cls}.")

BASE = os.environ.get("ROUTERAI_BASE_URL", "https://routerai.ru/api/v1").rstrip("/")
MODEL = os.environ.get("ROUTERAI_MODEL", "anthropic/claude-sonnet-4.6")
KEY = os.environ.get("ROUTERAI_API_KEY", "")


def ask(cls, code):
    body = json.dumps({"model": MODEL, "temperature": 0,
                       "messages": [{"role": "system", "content": SYS_EXEC.format(cls=cls)},
                                    {"role": "user", "content": (code or "")[:12000]}]}).encode()
    req = urllib.request.Request(BASE + "/chat/completions", data=body,
                                 headers={"Authorization": "Bearer " + KEY, "Content-Type": "application/json"})
    for _ in range(3):
        try:
            with urllib.request.urlopen(req, timeout=90) as r:
                txt = json.loads(r.read())["choices"][0]["message"]["content"]
            m = re.search(r'"exploitable"\s*:\s*(true|false)', txt, re.I)
            if m:
                return m.group(1).lower() == "true"
            m = re.search(r'\b(true|false)\b', txt, re.I)
            return (m.group(1).lower() == "true") if m else None
        except Exception:
            time.sleep(2)
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--test", default="data/bench/heldout_ALL.bench.jsonl")
    ap.add_argument("--out", default="data/bench/executor_heldout.json")
    ap.add_argument("--workers", type=int, default=8)
    a = ap.parse_args()
    global KEY
    if not KEY and os.path.exists("/root/RedTeam/.ra_key"):
        KEY = open("/root/RedTeam/.ra_key").read().strip()
    if not KEY:
        sys.exit("нет ROUTERAI_API_KEY / .ra_key")

    rows = [json.loads(l) for l in open(a.test, encoding="utf-8") if l.strip()]
    print(f"[executor-heldout] n={len(rows)} модель={MODEL}", file=sys.stderr)

    def work(r):
        wc = r["weak_class"]
        gold = wc in r.get("classes", [])
        expl = ask(wc, r["code"])
        return wc, gold, expl

    tp = collections.Counter(); fp = collections.Counter()
    fn = collections.Counter(); tn = collections.Counter(); err = 0
    done = 0
    with ThreadPoolExecutor(max_workers=a.workers) as ex:
        for fut in as_completed([ex.submit(work, r) for r in rows]):
            wc, gold, expl = fut.result()
            done += 1
            if expl is None:
                err += 1; continue
            if gold and expl: tp[wc] += 1
            elif gold and not expl: fn[wc] += 1
            elif not gold and expl: fp[wc] += 1
            else: tn[wc] += 1
            if done % 25 == 0:
                print(f"{done}/{len(rows)}", file=sys.stderr, flush=True)

    classes = sorted(set(tp) | set(fp) | set(fn) | set(tn))
    def prf(c):
        P = tp[c] / (tp[c] + fp[c]) if tp[c] + fp[c] else 0.0
        R = tp[c] / (tp[c] + fn[c]) if tp[c] + fn[c] else 0.0
        F = 2 * P * R / (P + R) if P + R else 0.0
        return P, R, F
    per = {c: prf(c) for c in classes}
    mP = sum(per[c][0] for c in classes) / max(1, len(classes))
    mR = sum(per[c][1] for c in classes) / max(1, len(classes))
    mF = sum(per[c][2] for c in classes) / max(1, len(classes))
    TP = sum(tp.values()); FP = sum(fp.values()); FN = sum(fn.values())
    microP = TP / (TP + FP) if TP + FP else 0
    microR = TP / (TP + FN) if TP + FN else 0

    print(f"\n[executor-heldout] ошибок(не размечено)={err}")
    print(f"MACRO  P={mP:.3f} R={mR:.3f} F1={mF:.3f}   MICRO P={microP:.3f} R={microR:.3f}")
    print("per-class P/R/F1:")
    for c in classes:
        P, R, F = per[c]
        print(f"  {c:24} P={P:.2f} R={R:.2f} F1={F:.3f}  (tp={tp[c]} fp={fp[c]} fn={fn[c]})")
    json.dump({"model": MODEL, "macro_P": mP, "macro_R": mR, "macro_F1": mF,
               "micro_P": microP, "micro_R": microR, "errors": err,
               "per_class": {c: {"P": per[c][0], "R": per[c][1], "F1": per[c][2],
                                 "tp": tp[c], "fp": fp[c], "fn": fn[c]} for c in classes}},
              open(a.out, "w"), ensure_ascii=False, indent=1)


if __name__ == "__main__":
    main()
