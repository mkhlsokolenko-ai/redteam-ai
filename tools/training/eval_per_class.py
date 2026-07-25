#!/usr/bin/env python3
"""
Per-class eval дообученного Qwen-8B-верификатора на held-out тесте (реальные).

Класс зашит в user-сообщение как "// класс-кандидат: <class>". Парсим, гоняем модель,
считаем accuracy/precision/recall ПО КЛАССАМ — видно, где Дорожка B помогла/недобрала.

Вход (на сервере): ~/verifier_test.jsonl, base Qwen3-8B + ~/verifier-8b-adapter
Выход: ~/eval-per-class.json + печать
Запуск (clare): ~/rt/bin/python eval_per_class.py
"""
import json, re, collections, torch
from transformers import AutoTokenizer, AutoModelForCausalLM, BitsAndBytesConfig
from peft import PeftModel

MODEL = "Qwen/Qwen3-8B"
ADAPTER = "/root/verifier-8b-adapter"


def main():
    rows = [json.loads(l) for l in open("verifier_test.jsonl", encoding="utf-8") if l.strip()]
    tok = AutoTokenizer.from_pretrained(MODEL)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    bnb = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",
                             bnb_4bit_compute_dtype=torch.bfloat16, bnb_4bit_use_double_quant=True)
    m = AutoModelForCausalLM.from_pretrained(MODEL, quantization_config=bnb, device_map="auto",
                                             attn_implementation="sdpa")
    m = PeftModel.from_pretrained(m, ADAPTER)
    m.eval()

    per = collections.defaultdict(lambda: {"tp": 0, "tn": 0, "fp": 0, "fn": 0, "bad": 0, "n": 0})
    for r in rows:
        user = r["messages"][1]["content"]
        mcls = re.search(r"класс-кандидат:\s*([a-z0-9_]+)", user)
        cls = mcls.group(1) if mcls else "?"
        gt = json.loads(r["messages"][2]["content"])["vuln"]
        prompt = tok.apply_chat_template(r["messages"][:2], tokenize=False, add_generation_prompt=True)
        ids = tok(prompt, return_tensors="pt", truncation=True, max_length=3072).to(m.device)
        with torch.no_grad():
            g = m.generate(**ids, max_new_tokens=128, do_sample=False, pad_token_id=tok.pad_token_id)
        out = tok.decode(g[0][ids.input_ids.shape[1]:], skip_special_tokens=True)
        d = per[cls]; d["n"] += 1
        pred = None
        for rx in (r'"vuln"\s*:\s*(true|false)', r'\bvuln\b["\']?\s*[:=]\s*(true|false)', r'\b(true|false)\b'):
            mm = re.search(rx, out, re.I)
            if mm:
                pred = mm.group(1).lower() == "true"; break
        if pred is None:
            d["bad"] += 1; continue
        if gt and pred: d["tp"] += 1
        elif gt and not pred: d["fn"] += 1
        elif not gt and pred: d["fp"] += 1
        else: d["tn"] += 1

    print(f"{'класс':22} n  acc   P     R    (tp/tn/fp/fn, unparsed)")
    tot = collections.Counter()
    for cls in sorted(per):
        d = per[cls]
        n = d["tp"] + d["tn"] + d["fp"] + d["fn"]
        acc = (d["tp"] + d["tn"]) / n if n else 0
        p = d["tp"] / (d["tp"] + d["fp"]) if (d["tp"] + d["fp"]) else 0
        rec = d["tp"] / (d["tp"] + d["fn"]) if (d["tp"] + d["fn"]) else 0
        print(f"{cls:22} {d['n']:2} {acc:.2f}  {p:.2f}  {rec:.2f}  ({d['tp']}/{d['tn']}/{d['fp']}/{d['fn']}, bad={d['bad']})")
        for k in ("tp", "tn", "fp", "fn", "bad"): tot[k] += d[k]
    N = tot["tp"] + tot["tn"] + tot["fp"] + tot["fn"]
    print(f"{'ИТОГО':22} {sum(d['n'] for d in per.values()):2} "
          f"{(tot['tp']+tot['tn'])/N:.2f}  "
          f"unparsed={tot['bad']}")
    json.dump({k: dict(v) for k, v in per.items()}, open("eval-per-class.json", "w"),
              ensure_ascii=False, indent=2)


if __name__ == "__main__":
    main()
