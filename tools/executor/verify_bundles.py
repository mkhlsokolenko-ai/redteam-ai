#!/usr/bin/env python3
"""
Red Team AI — прогон ДООБУЧЕННОГО верификатора Qwen-8B на готовых bundle.

Стадия-верификатор боевого каскада с НАШИМ адаптером (не базовым qwen). Читает jsonl
{repo,class,bundle_text}, выдаёт вердикт по каждому. Формат-фиксы: TAIL-инструкция,
max_length 3072, мягкий парсинг (как в train_verifier).

Вход:  ~/fat_examples.jsonl (или --in)
Адаптер: ~/verifier-8b-adapter
Выход: ~/fat_verdicts.json + печать
Запуск (clare): ~/rt/bin/python verify_bundles.py
"""
import argparse, json, re, torch
from transformers import AutoTokenizer, AutoModelForCausalLM, BitsAndBytesConfig
from peft import PeftModel

MODEL = "Qwen/Qwen3-8B"
ADAPTER = "/root/verifier-8b-adapter"
SYSTEM = (
    "Ты — верификатор уязвимостей. Тебе дают код (иногда со звеньями потока данных и "
    "окружением). Определи, есть ли РЕАЛЬНАЯ уязвимость указанного типа, учитывая контекст "
    "(cross-file защиты, auth, noindex, шифрование, проверку владельца, egress данных). "
    "ФОРМАТ ОТВЕТА: ровно ОДИН валидный JSON-объект и НИЧЕГО больше. Начни с символа '{', "
    "поле \"vuln\" (true|false) ПЕРВЫМ, затем \"reason\" (максимум 100 символов). "
    "Без markdown, без ```, без текста вне JSON. Пример: {\"vuln\": true, \"reason\": \"...\"}")
TAIL = ("\n\n=== ЗАДАЧА ===\nНа основе кода выше ответь РОВНО одним JSON-объектом "
        "и ничем больше: {\"vuln\": true|false, \"reason\": \"<кратко>\"}")


def parse_vuln(out):
    for rx in (r'"vuln"\s*:\s*(true|false)', r'\bvuln\b["\']?\s*[:=]\s*(true|false)', r'\b(true|false)\b'):
        m = re.search(rx, out, re.I)
        if m:
            return m.group(1).lower() == "true"
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="inp", default="fat_examples.jsonl")
    args = ap.parse_args()
    rows = [json.loads(l) for l in open(args.inp, encoding="utf-8") if l.strip()]

    tok = AutoTokenizer.from_pretrained(MODEL)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    bnb = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",
                             bnb_4bit_compute_dtype=torch.bfloat16, bnb_4bit_use_double_quant=True)
    m = AutoModelForCausalLM.from_pretrained(MODEL, quantization_config=bnb, device_map="auto",
                                             attn_implementation="sdpa")
    m = PeftModel.from_pretrained(m, ADAPTER)
    m.eval()

    out, conf, ref, bad = [], 0, 0, 0
    agree = 0  # согласие с teacher-меткой (если есть)
    for i, r in enumerate(rows, 1):
        user = f"// класс-кандидат: {r['class']}\n" + r.get("bundle_text", "")[:8000] + TAIL
        msgs = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user}]
        prompt = tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)
        ids = tok(prompt, return_tensors="pt", truncation=True, max_length=3072).to(m.device)
        with torch.no_grad():
            g = m.generate(**ids, max_new_tokens=128, do_sample=False, pad_token_id=tok.pad_token_id)
        gen = tok.decode(g[0][ids.input_ids.shape[1]:], skip_special_tokens=True)
        pred = parse_vuln(gen)
        verdict = "CONFIRMED" if pred is True else ("REFUTED" if pred is False else "UNPARSED")
        if pred is True: conf += 1
        elif pred is False: ref += 1
        else: bad += 1
        rsn = ""
        mr = re.search(r'"reason"\s*:\s*"([^"]*)"', gen)
        if mr: rsn = mr.group(1)
        tl = r.get("teacher_label")
        if pred is not None and tl in ("vulnerable", "safe"):
            if (pred and tl == "vulnerable") or (not pred and tl == "safe"):
                agree += 1
        out.append({"repo": r["repo"], "class": r["class"], "verdict": verdict,
                    "teacher": tl, "reason": rsn})
        print(f"[{i}/{len(rows)}] {verdict:10} teacher={str(tl)[:4]:4} {r['class']:20} {r['repo']}", flush=True)

    json.dump(out, open("fat_verdicts.json", "w"), ensure_ascii=False, indent=2)
    print(f"\n=== ИТОГ ===")
    print(f"CONFIRMED {conf} · REFUTED {ref} · UNPARSED {bad}")
    print(f"согласие с teacher (deepseek): {agree}/{len(rows)-bad}")


if __name__ == "__main__":
    main()
