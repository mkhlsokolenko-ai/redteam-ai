#!/usr/bin/env python3
"""
Red Team AI — квант-бенч дообученного Qwen-8B-верификатора: bf16 vs 8-bit vs 4-bit.

Замер (не гадание): один и тот же val, один и тот же адаптер, меняется ТОЛЬКО точность
инференса. Даёт кривую качество-vs-VRAM для верификатора -> обоснованный выбор точности/карты.

Вход:  ~/verifier_val.jsonl, base Qwen3-8B, ~/verifier-8b-adapter
Выход: ~/quant_bench.json + печать
Запуск (L4): ~/rt/bin/python quant_bench.py
"""
import json, re, time, torch, gc
from transformers import AutoTokenizer, AutoModelForCausalLM, BitsAndBytesConfig
from peft import PeftModel

MODEL = "Qwen/Qwen3-8B"
ADAPTER = "/root/verifier-8b-adapter"


def load(p): return [json.loads(l) for l in open(p, encoding="utf-8") if l.strip()]


def build(mode, tok):
    kw = dict(device_map="auto", attn_implementation="sdpa")
    if mode == "bf16":
        kw["dtype"] = torch.bfloat16
    elif mode == "8bit":
        kw["quantization_config"] = BitsAndBytesConfig(load_in_8bit=True)
    elif mode == "4bit":
        kw["quantization_config"] = BitsAndBytesConfig(
            load_in_4bit=True, bnb_4bit_quant_type="nf4",
            bnb_4bit_compute_dtype=torch.bfloat16, bnb_4bit_use_double_quant=True)
    m = AutoModelForCausalLM.from_pretrained(MODEL, **kw)
    m = PeftModel.from_pretrained(m, ADAPTER)
    m.eval()
    return m


def evaluate(m, tok, va):
    tp = tn = fp = fn = bad = 0
    for r in va:
        msgs = r["messages"][:2]
        gt = json.loads(r["messages"][2]["content"])["vuln"]
        prompt = tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)
        ids = tok(prompt, return_tensors="pt", truncation=True, max_length=2048).to(m.device)
        with torch.no_grad():
            g = m.generate(**ids, max_new_tokens=80, do_sample=False, pad_token_id=tok.pad_token_id)
        out = tok.decode(g[0][ids.input_ids.shape[1]:], skip_special_tokens=True)
        mt = re.search(r'"vuln"\s*:\s*(true|false)', out)
        if not mt:
            bad += 1; continue
        pred = mt.group(1) == "true"
        if gt and pred: tp += 1
        elif gt and not pred: fn += 1
        elif not gt and pred: fp += 1
        else: tn += 1
    n = tp + tn + fp + fn
    return {"acc": round((tp+tn)/n, 3) if n else 0,
            "prec": round(tp/(tp+fp), 3) if (tp+fp) else 0,
            "rec": round(tp/(tp+fn), 3) if (tp+fn) else 0,
            "tp": tp, "tn": tn, "fp": fp, "fn": fn, "unparsed": bad}


def main():
    va = load("verifier_val.jsonl")
    tok = AutoTokenizer.from_pretrained(MODEL)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    res = {}
    for mode in ["bf16", "8bit", "4bit"]:
        t0 = time.time()
        m = build(mode, tok)
        vram = round(torch.cuda.max_memory_allocated() / 1e9, 1)
        torch.cuda.reset_peak_memory_stats()
        r = evaluate(m, tok, va)
        r["load_gen_sec"] = round(time.time() - t0, 1)
        r["vram_gb"] = vram
        res[mode] = r
        print(f"{mode:5}  acc={r['acc']} prec={r['prec']} rec={r['rec']}  "
              f"tp{r['tp']}/tn{r['tn']}/fp{r['fp']}/fn{r['fn']} unparsed={r['unparsed']}  "
              f"VRAM~{vram}GB  {r['load_gen_sec']}s", flush=True)
        del m; gc.collect(); torch.cuda.empty_cache()
    json.dump(res, open("quant_bench.json", "w"), ensure_ascii=False, indent=2)
    print("\n-> quant_bench.json")
    # дельта относительно bf16
    base = res["bf16"]["acc"]
    for mode in ["8bit", "4bit"]:
        print(f"{mode}: Δacc vs bf16 = {round(res[mode]['acc']-base, 3):+}")


if __name__ == "__main__":
    main()
