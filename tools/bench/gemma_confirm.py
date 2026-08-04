#!/usr/bin/env python3
"""
Gemma self-strict confirm: перепроверяет ТОЛЬКО кандидатов, что Gemma пометила
(loose-scan), СТРОГИМ промптом эксплуатируемости. Confirm видит a3 (это та же Gemma),
поэтому не ветирует TP как a3-слепые Mistral/Yi — только режет FP по высокой планке.
"""
import argparse, json, re, sys, time, hashlib
import torch
from transformers import AutoTokenizer, AutoModelForCausalLM

STRICT_SYS = (
    "Ты — СТРОГИЙ верификатор эксплуатируемости AppSec. Класс-кандидат: {cls}. "
    "Подтверди РЕАЛЬНУЮ эксплуатируемую уязвимость ТОЛЬКО если ВСЕ условия выполнены: "
    "(a) есть конкретная точка пользовательского/внешнего ввода; "
    "(b) ввод достигает опасного sink БЕЗ санитизации/параметризации/валидации/проверки прав; "
    "(c) в окружении нет защиты, которая это гасит. "
    "При ЛЮБОМ сомнении отвечай false. Ответь строго ОДНИМ JSON и ничего больше: "
    "{{\"vuln\": true}} или {{\"vuln\": false}}.")


def parse_vuln(out):
    t = re.sub(r"<think>.*?</think>", "", out, flags=re.S)
    for rx in (r'"vuln"\s*:\s*(true|false)', r'\bvuln\b["\']?\s*[:=]\s*(true|false)', r'\b(true|false)\b'):
        m = re.search(rx, t, re.I)
        if m:
            return m.group(1).lower() == "true"
    return None


def sha(s):
    return hashlib.sha256((s or "").strip().encode("utf-8", "ignore")).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True)
    ap.add_argument("--test", required=True)
    ap.add_argument("--flagged", required=True, help="loose-scan spec (берём vuln=true)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--batch", type=int, default=6)
    ap.add_argument("--max-new", type=int, default=16)
    a = ap.parse_args()

    code = {}
    for l in open(a.test, encoding="utf-8"):
        if l.strip():
            r = json.loads(l); code[sha(r["code"])] = r["code"]
    flagged = []
    for l in open(a.flagged, encoding="utf-8"):
        if not l.strip():
            continue
        r = json.loads(l)
        if r.get("vuln") and r["sha"] in code:
            flagged.append((r["sha"], r["cls"]))
    print(f"[confirm] флагов Gemma к строгой перепроверке: {len(flagged)}", file=sys.stderr, flush=True)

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

    def build(cls, c):
        msgs = [{"role": "system", "content": STRICT_SYS.format(cls=cls)},
                {"role": "user", "content": (c or "")[:12000]}]
        try:
            return tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)
        except Exception:
            return STRICT_SYS.format(cls=cls) + "\n\n" + (c or "")[:12000]

    t0 = time.time()
    with open(a.out, "w", encoding="utf-8") as w:
        for i in range(0, len(flagged), a.batch):
            chunk = flagged[i:i + a.batch]
            prompts = [build(cls, code[s]) for s, cls in chunk]
            enc = tok(prompts, return_tensors="pt", padding=True, truncation=True,
                      max_length=4096).to(model.device)
            with torch.no_grad():
                gen = model.generate(**enc, max_new_tokens=a.max_new, do_sample=False,
                                     pad_token_id=tok.pad_token_id)
            outs = tok.batch_decode(gen[:, enc["input_ids"].shape[1]:], skip_special_tokens=True)
            for (s, cls), o in zip(chunk, outs):
                w.write(json.dumps({"sha": s, "cls": cls, "vuln": bool(parse_vuln(o))}) + "\n")
            w.flush()
            print(f"{i+len(chunk)}/{len(flagged)} {(i+len(chunk))/max(1e-6,time.time()-t0):.1f}/s",
                  file=sys.stderr, flush=True)
    print(f"[confirm] → {a.out}", flush=True)


if __name__ == "__main__":
    main()
