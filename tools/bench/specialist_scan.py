#!/usr/bin/env python3
"""
Red Team AI — zero-shot СПЕЦИАЛИСТ по слепым классам (без обучения).

Реалистичный прогон: для КАЖДОГО файла проверяем КАЖДЫЙ целевой (слепой) класс
бинарно «есть ли тут уязвимость класса X?» — БЕЗ знания weak_class (как в проде).
Декоррелир-база (Mistral/Yi) видит a3/a5/b2, где Qwen слеп; используем её zero-shot
(fine-tuning это зрение убивает — путь 3). Выход: {sha, cls, vuln} по всем парам.
"""
import argparse, json, re, sys, time, hashlib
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


def sha(s: str) -> str:
    return hashlib.sha256((s or "").strip().encode("utf-8", "ignore")).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True)
    ap.add_argument("--test", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--classes", required=True, help="целевые классы через запятую")
    ap.add_argument("--batch", type=int, default=16)
    ap.add_argument("--max-new", type=int, default=16)
    a = ap.parse_args()

    classes = [c.strip() for c in a.classes.split(",") if c.strip()]
    rows = [json.loads(l) for l in open(a.test, encoding="utf-8") if l.strip()]
    # реалистично: каждый файл × каждый целевой класс (вслепую)
    pairs = [(sha(r["code"]), c, r["code"]) for r in rows for c in classes]
    print(f"[{a.base}] файлов={len(rows)} классов={len(classes)} пар={len(pairs)}", file=sys.stderr, flush=True)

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

    def build(cls, code):
        msgs = [{"role": "system", "content": SYS.format(cls=cls)},
                {"role": "user", "content": (code or "")[:12000]}]
        try:
            return tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)
        except Exception:
            return SYS.format(cls=cls) + "\n\n" + (code or "")[:12000]

    t0 = time.time()
    with open(a.out, "w", encoding="utf-8") as w:
        for i in range(0, len(pairs), a.batch):
            chunk = pairs[i:i + a.batch]
            prompts = [build(c, code) for _, c, code in chunk]
            enc = tok(prompts, return_tensors="pt", padding=True, truncation=True,
                      max_length=4096).to(model.device)
            with torch.no_grad():
                gen = model.generate(**enc, max_new_tokens=a.max_new, do_sample=False,
                                     pad_token_id=tok.pad_token_id)
            outs = tok.batch_decode(gen[:, enc["input_ids"].shape[1]:], skip_special_tokens=True)
            for (s, c, _), o in zip(chunk, outs):
                w.write(json.dumps({"sha": s, "cls": c, "vuln": bool(parse_vuln(o))},
                                   ensure_ascii=False) + "\n")
            w.flush()
            n = i + len(chunk)
            r = n / max(1e-6, time.time() - t0)
            print(f"{n}/{len(pairs)} {r:.1f}/s", file=sys.stderr, flush=True)
    print(f"[{a.base}] → {a.out}", flush=True)


if __name__ == "__main__":
    main()
