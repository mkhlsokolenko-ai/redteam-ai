#!/usr/bin/env python3
"""
Плечо C (заготовка) — surface-предсказания Гончей v3 по A/B-корпусу.

Гоняется НА СЕРВЕРЕ (там base+адаптер закешированы). Для каждого A/B-кейса Гончая
предсказывает набор surface-классов. Пусто = Гончая НЕ пропускает кейс дальше к Стратегу.

Вход:  ~/corpus.jsonl  (A/B-корпус, поле code)
Адаптер: ~/hound-surface-adapter
Выход: ~/ab_hound_preds.json  {id: [classes]}

Запуск (на сервере): ~/rt/bin/python infer_hound_ab.py
"""
import json, re, torch
from transformers import AutoTokenizer, AutoModelForCausalLM
from peft import PeftModel

BASE = "Qwen/Qwen2.5-Coder-3B-Instruct"
ADAPTER = "/root/hound-surface-adapter"
SYSTEM = ("Ты — детектор ПОВЕРХНОСТИ уязвимостей в vibe-coded коде. По фрагменту определи, "
          "какие классы уязвимой поверхности в нём присутствуют (не обязательно эксплуатируемые "
          "— это решит другой агент). Ответ строго JSON: {\"classes\": [<список class_id или пусто>]}.")


def main():
    tok = AutoTokenizer.from_pretrained(BASE)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    model = AutoModelForCausalLM.from_pretrained(BASE, dtype=torch.bfloat16,
                                                 device_map="auto", attn_implementation="sdpa")
    model = PeftModel.from_pretrained(model, ADAPTER)
    model.eval()

    cases = [json.loads(l) for l in open("/root/corpus.jsonl", encoding="utf-8")]
    out = {}
    for c in cases:
        msgs = [{"role": "system", "content": SYSTEM},
                {"role": "user", "content": c["code"][:4000]}]
        prompt = tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)
        ids = tok(prompt, return_tensors="pt", truncation=True, max_length=1024).to(model.device)
        with torch.no_grad():
            g = model.generate(**ids, max_new_tokens=96, do_sample=False, pad_token_id=tok.pad_token_id)
        gen = tok.decode(g[0][ids.input_ids.shape[1]:], skip_special_tokens=True)
        cls = []
        m = re.search(r"\{.*\}", gen, re.S)
        if m:
            try: cls = json.loads(m.group(0)).get("classes", [])
            except Exception: pass
        out[c["id"]] = cls
        print(f"{c['id']:28} label={c['label']:7} regex_exp={c['regex_expected']:7} -> hound={cls}", flush=True)

    json.dump(out, open("/root/ab_hound_preds.json", "w"), ensure_ascii=False, indent=2)
    print("\n-> /root/ab_hound_preds.json")


if __name__ == "__main__":
    main()
