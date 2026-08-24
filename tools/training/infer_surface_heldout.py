#!/usr/bin/env python3
"""Инференс surface-детектора (база+LoRA) по held-out → pred-file для bench_models.py --pred-file.
Юзает ТОТ ЖЕ system-промпт, на котором детектор обучался. key = sha256(code.strip())."""
import json, sys, hashlib, argparse, re
import torch
from transformers import AutoModelForCausalLM, AutoTokenizer
from peft import PeftModel

SYSTEM = ('Ты — детектор ПОВЕРХНОСТИ уязвимостей в vibe-coded коде. По фрагменту определи, какие '
          'классы уязвимой поверхности в нём присутствуют (не обязательно эксплуатируемые — это решит '
          'другой агент). Ответ строго JSON: {"classes": [<список class_id или пусто>]}.')


def sha(s):
    return hashlib.sha256((s or "").strip().encode("utf-8", "ignore")).hexdigest()


def parse_classes(gen):
    for m in re.finditer(r"\{.*?\}", gen, re.S):
        try:
            obj = json.loads(m.group(0))
        except Exception:
            continue
        if isinstance(obj, dict) and "classes" in obj:
            return [c for c in obj["classes"] if isinstance(c, str)]
    return []


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True)
    ap.add_argument("--adapter", required=True)
    ap.add_argument("--test", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    tok = AutoTokenizer.from_pretrained(a.adapter)
    model = AutoModelForCausalLM.from_pretrained(a.base, torch_dtype=torch.bfloat16, device_map="cuda")
    model = PeftModel.from_pretrained(model, a.adapter)
    model.eval()

    items = [json.loads(l) for l in open(a.test, encoding="utf-8") if l.strip()]
    print(f"[infer] {len(items)} примеров", flush=True)
    out = open(a.out, "w", encoding="utf-8")
    for i, d in enumerate(items):
        code = d["code"]
        msgs = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": code}]
        text = tok.apply_chat_template(msgs, add_generation_prompt=True, tokenize=False)
        inputs = tok(text, return_tensors="pt").to("cuda")
        with torch.no_grad():
            gen = model.generate(**inputs, max_new_tokens=64, do_sample=False,
                                 pad_token_id=tok.pad_token_id or tok.eos_token_id)
        txt = tok.decode(gen[0][inputs["input_ids"].shape[1]:], skip_special_tokens=True)
        cls = parse_classes(txt)
        out.write(json.dumps({"key": sha(code), "classes": cls}, ensure_ascii=False) + "\n")
        out.flush()
        if (i + 1) % 50 == 0:
            print(f"  {i+1}/{len(items)}", flush=True)
    out.close()
    print(f"→ {a.out}", flush=True)


if __name__ == "__main__":
    main()
