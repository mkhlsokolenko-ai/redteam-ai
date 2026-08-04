#!/usr/bin/env python3
"""ЛОКАЛЬНЫЙ Экзекьютер на held-out: Gemma-12B (на боксе, БЕЗ egress) + exploit-construction фрейминг.
Вопрос: даёт ли ЛОКАЛЬНАЯ модель тот же precision-скачок, что Sonnet (0.594→0.811), или это умеет
только фронтир? Скор P/R/F1 vs gold. Сравнение с binary-Gemma (minibench_gemma12b) и Sonnet-Экзекьютер."""
import argparse, json, os, re, sys, time, collections, warnings
warnings.filterwarnings("ignore")
import torch
from transformers import AutoTokenizer, AutoModelForCausalLM

SYS_EXEC = (
    "Ты — Экзекьютер: red-team эксплойт-инженер. Дают код + класс-кандидат. ПОСТРОЙ конкретную РАБОЧУЮ "
    "атаку, НЕ оценивай абстрактно. Нужны ВСЕ четыре условия: (1) точка НЕДОВЕРЕННОГО ВНЕШНЕГО ввода "
    "(запрос пользователя / загруженный им файл / сторонний контент) — НЕ разработчик и НЕ локальные/"
    "хардкод-данные; (2) путь ввод→опасный sink; (3) на этом пути ОТСУТСТВУЕТ guard (auth/tenant/"
    "sanitizer/ownership); (4) код исполняется в РАЗВЁРНУТОМ многопользовательском продукте. "
    "ЭКСПЛУАТИРУЕМО только если строится рабочая атака при ВСЕХ четырёх. Верни false, если ЛЮБОЕ из: "
    "ввод не пользовательский ИЛИ данные самоконтролируемые/локальные (напр. from_documents по локальным "
    "файлам, хардкод-корпус, свой индекс); guard присутствует; это ДЕМО/ПРИМЕР/tutorial/notebook/sample/"
    "cookbook/recipe (иллюстративный скрипт, не продукт); dev/debug-настройка (dev_prompt, debug-флаг); "
    "чисто библиотечный внутренний код без точки входа. Лучше пропустить сомнительное (false), чем "
    "раздуть флуд. Ответь РОВНО одним JSON: {{\"exploitable\": true|false, \"chain\": \"<кратко>\"}}. Класс-кандидат: {cls}.")


def parse_expl(out):
    t = re.sub(r"<think>.*?</think>", "", out, flags=re.S)
    m = re.search(r'"exploitable"\s*:\s*(true|false)', t, re.I)
    if m:
        return m.group(1).lower() == "true"
    m = re.search(r'\b(true|false)\b', t, re.I)
    return (m.group(1).lower() == "true") if m else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--test", default="data/bench/heldout_ALL.bench.jsonl")
    ap.add_argument("--base", default="yuxinlu1/gemma-4-12B-coder-fable5-composer2.5-v1")
    ap.add_argument("--out", default="data/bench/executor_heldout_local.json")
    ap.add_argument("--batch", type=int, default=8)
    a = ap.parse_args()

    rows = [json.loads(l) for l in open(a.test, encoding="utf-8") if l.strip()]
    tok = AutoTokenizer.from_pretrained(a.base, trust_remote_code=True)
    tok.padding_side = "left"
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    try:
        model = AutoModelForCausalLM.from_pretrained(a.base, torch_dtype=torch.bfloat16,
                                                     device_map="auto", trust_remote_code=True,
                                                     attn_implementation="sdpa")
    except Exception:
        model = AutoModelForCausalLM.from_pretrained(a.base, torch_dtype=torch.bfloat16,
                                                     device_map="auto", trust_remote_code=True)
    model.eval()
    print(f"[exec-local] n={len(rows)} base={a.base}", file=sys.stderr)

    def build(cls, code):
        msgs = [{"role": "system", "content": SYS_EXEC.format(cls=cls)},
                {"role": "user", "content": (code or "")[:11000]}]
        try:
            return tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)
        except Exception:
            return SYS_EXEC.format(cls=cls) + "\n\n" + (code or "")[:11000]

    tp = collections.Counter(); fp = collections.Counter()
    fn = collections.Counter(); tn = collections.Counter(); err = 0
    t0 = time.time()
    for i in range(0, len(rows), a.batch):
        chunk = rows[i:i + a.batch]
        prompts = [build(r["weak_class"], r["code"]) for r in chunk]
        enc = tok(prompts, return_tensors="pt", padding=True, truncation=True, max_length=4096).to(model.device)
        with torch.no_grad():
            gen = model.generate(**enc, max_new_tokens=40, do_sample=False, pad_token_id=tok.pad_token_id)
        outs = tok.batch_decode(gen[:, enc["input_ids"].shape[1]:], skip_special_tokens=True)
        for r, o in zip(chunk, outs):
            wc = r["weak_class"]; gold = wc in r.get("classes", [])
            expl = parse_expl(o)
            if expl is None:
                err += 1; continue
            if gold and expl: tp[wc] += 1
            elif gold and not expl: fn[wc] += 1
            elif not gold and expl: fp[wc] += 1
            else: tn[wc] += 1
        print(f"{i+len(chunk)}/{len(rows)} {time.time()-t0:.0f}s", file=sys.stderr, flush=True)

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
    print(f"\n[exec-local] err={err}")
    print(f"MACRO P={mP:.3f} R={mR:.3f} F1={mF:.3f}  MICRO P={TP/(TP+FP) if TP+FP else 0:.3f} R={TP/(TP+FN) if TP+FN else 0:.3f}")
    for c in classes:
        P, R, F = per[c]
        print(f"  {c:24} P={P:.2f} R={R:.2f} F1={F:.3f}  (tp={tp[c]} fp={fp[c]} fn={fn[c]})")
    json.dump({"base": a.base, "macro_P": mP, "macro_R": mR, "macro_F1": mF, "errors": err,
               "per_class": {c: {"P": per[c][0], "R": per[c][1], "F1": per[c][2],
                                 "tp": tp[c], "fp": fp[c], "fn": fn[c]} for c in classes}},
              open(a.out, "w"), ensure_ascii=False, indent=1)


if __name__ == "__main__":
    main()
