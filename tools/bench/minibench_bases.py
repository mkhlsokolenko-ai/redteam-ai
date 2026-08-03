#!/usr/bin/env python3
"""
Red Team AI — мини-бенч БАЗ для выбора субстрата Гончей-7B (zero-shot, БЕЗ обучения).

Вопрос: какая база лучше как СЫРЬЁ под дообучение — по латентной способности
детектить reasoning/capacity-классы (особенно a3/a5, где Qwen=0.00 на held-out)
и по ДЕКОРРЕЛЯЦИИ предсказаний между базами (ниже согласие = комплементарнее в ансамбле).

Zero-shot бинарный судья: (файл, целевой_класс=weak_class) → {vuln:true|false}.
Метрики: per-class P/R/F1 + macro; preds сохраняются для расчёта agreement между базами.
"""
import argparse, json, re, sys, time, collections
import torch
from transformers import AutoTokenizer, AutoModelForCausalLM

SYS = ("Ты — судья AppSec. Дают целевой файл. Класс-кандидат: {cls}. Реально ли это "
       "уязвимость ИМЕННО данного класса? Учитывай окружение и поток данных. Ответь строго "
       "ОДНИМ JSON и ничего больше: {{\"vuln\": true}} или {{\"vuln\": false}}.")


def parse_vuln(out: str):
    t = re.sub(r"<think>.*?</think>", "", out, flags=re.S)
    for rx in (r'"vuln"\s*:\s*(true|false)', r'\bvuln\b["\']?\s*[:=]\s*(true|false)', r'\b(true|false)\b'):
        m = re.search(rx, t, re.I)
        if m:
            return m.group(1).lower() == "true"
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True)
    ap.add_argument("--test", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--batch", type=int, default=16)
    ap.add_argument("--max-new", type=int, default=16)
    a = ap.parse_args()

    rows = [json.loads(l) for l in open(a.test, encoding="utf-8") if l.strip()]
    print(f"[{a.base}] грузим базу…", file=sys.stderr, flush=True)
    tok = AutoTokenizer.from_pretrained(a.base, trust_remote_code=True)
    tok.padding_side = "left"
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    try:
        model = AutoModelForCausalLM.from_pretrained(a.base, torch_dtype=torch.bfloat16,
                                                     device_map="auto", trust_remote_code=True,
                                                     attn_implementation="sdpa")
    except Exception:
        # некоторые арх. (blocksparse/mamba) не поддерживают sdpa-override
        model = AutoModelForCausalLM.from_pretrained(a.base, torch_dtype=torch.bfloat16,
                                                     device_map="auto", trust_remote_code=True)
    model.eval()

    def build(cls, code):
        msgs = [{"role": "system", "content": SYS.format(cls=cls)},
                {"role": "user", "content": (code or "")[:12000]}]
        try:
            return tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)
        except Exception:
            return SYS.format(cls=cls) + "\n\n" + (code or "")[:12000]

    preds = []
    t0 = time.time()
    for i in range(0, len(rows), a.batch):
        chunk = rows[i:i + a.batch]
        prompts = [build(r["weak_class"], r["code"]) for r in chunk]
        enc = tok(prompts, return_tensors="pt", padding=True, truncation=True,
                  max_length=4096).to(model.device)
        with torch.no_grad():
            gen = model.generate(**enc, max_new_tokens=a.max_new, do_sample=False,
                                 pad_token_id=tok.pad_token_id)
        outs = tok.batch_decode(gen[:, enc.input_ids.shape[1]:], skip_special_tokens=True)
        for r, o in zip(chunk, outs):
            gold = r["weak_class"] in r.get("classes", [])
            preds.append([r["weak_class"], gold, parse_vuln(o)])
        print(f"{i+len(chunk)}/{len(rows)} {time.time()-t0:.0f}s", file=sys.stderr, flush=True)

    tp = collections.Counter(); fp = collections.Counter()
    fn = collections.Counter(); tn = collections.Counter()
    for cls, gold, pred in preds:
        p = bool(pred)
        if gold and p: tp[cls] += 1
        elif gold and not p: fn[cls] += 1
        elif not gold and p: fp[cls] += 1
        else: tn[cls] += 1

    def prf(c):
        P = tp[c]/(tp[c]+fp[c]) if tp[c]+fp[c] else 0.0
        R = tp[c]/(tp[c]+fn[c]) if tp[c]+fn[c] else 0.0
        F = 2*P*R/(P+R) if P+R else 0.0
        return {"P": round(P, 3), "R": round(R, 3), "F1": round(F, 3),
                "tp": tp[c], "fp": fp[c], "fn": fn[c], "tn": tn[c]}

    classes = sorted(set(tp) | set(fp) | set(fn) | set(tn))
    per = {c: prf(c) for c in classes}
    mR = sum(per[c]["R"] for c in classes)/len(classes)
    mF = sum(per[c]["F1"] for c in classes)/len(classes)
    json.dump({"base": a.base, "n": len(rows), "macro_R": round(mR, 3), "macro_F1": round(mF, 3),
               "per_class": per, "preds": preds}, open(a.out, "w"), ensure_ascii=False, indent=1)
    print(f"[{a.base}] macro_R={mR:.3f} macro_F1={mF:.3f} → {a.out}", flush=True)


if __name__ == "__main__":
    main()
