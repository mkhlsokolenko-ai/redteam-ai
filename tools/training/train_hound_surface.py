#!/usr/bin/env python3
"""
Red Team AI — H1/v3: обучение Гончей на SURFACE-таргет (мульти-лейбл).

Гончая учится детектить ПОВЕРХНОСТЬ (какие классы-кандидаты присутствуют), а не vuln/safe.
Данные: surface_train/val.jsonl (SFT messages, assistant = {"classes":[...]}).
bf16 LoRA на Qwen2.5-Coder-3B. Eval — per-class surface recall (предсказал ли класс, когда он в gt).

Запуск (на сервере в venv):  ~/rt/bin/python train_hound_surface.py
Выход: ~/hound-surface-adapter/ + eval-surface.json
"""
import json, re, collections, torch
from datasets import Dataset
from transformers import AutoTokenizer, AutoModelForCausalLM
from peft import LoraConfig
from trl import SFTTrainer, SFTConfig

MODEL = "Qwen/Qwen2.5-Coder-3B-Instruct"


def load(p): return [json.loads(l) for l in open(p, encoding="utf-8")]


def main():
    tr = load("data/training/surface_train.jsonl")
    va = load("data/training/surface_val.jsonl")
    print(f"train={len(tr)} val={len(va)}")
    ds = Dataset.from_list([{"messages": r["messages"]} for r in tr])

    tok = AutoTokenizer.from_pretrained(MODEL)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    model = AutoModelForCausalLM.from_pretrained(
        MODEL, dtype=torch.bfloat16, device_map="auto", attn_implementation="sdpa")

    lora = LoraConfig(r=16, lora_alpha=32, lora_dropout=0.05, task_type="CAUSAL_LM",
                      target_modules=["q_proj", "k_proj", "v_proj", "o_proj",
                                      "gate_proj", "up_proj", "down_proj"])
    cfg = SFTConfig(output_dir="hound-surface", num_train_epochs=2,
                    per_device_train_batch_size=4, gradient_accumulation_steps=2,
                    learning_rate=2e-4, warmup_ratio=0.03, lr_scheduler_type="cosine",
                    bf16=True, logging_steps=25, save_strategy="epoch",
                    max_length=1024, packing=False,
                    gradient_checkpointing=True,
                    gradient_checkpointing_kwargs={"use_reentrant": False},
                    report_to="none")
    trainer = SFTTrainer(model=model, args=cfg, train_dataset=ds,
                         peft_config=lora, processing_class=tok)
    trainer.train()
    trainer.save_model("hound-surface-adapter")
    print("=== адаптер: hound-surface-adapter ===")

    # ---- EVAL: per-class surface recall (стратифицированная подвыборка ~800) ----
    model.eval()
    step = max(1, len(va) // 800)
    va_eval = va[::step]
    print(f"eval на {len(va_eval)} из {len(va)} val-примеров (stride={step})")
    tp = collections.Counter(); gt = collections.Counter()
    exact = 0
    for r in va_eval:
        msgs = r["messages"]
        prompt = tok.apply_chat_template(msgs[:2], tokenize=False, add_generation_prompt=True)
        ids = tok(prompt, return_tensors="pt", truncation=True, max_length=1024).to(model.device)
        with torch.no_grad():
            out = model.generate(**ids, max_new_tokens=96, do_sample=False, pad_token_id=tok.pad_token_id)
        gen = tok.decode(out[0][ids.input_ids.shape[1]:], skip_special_tokens=True)
        pred = set()
        m = re.search(r"\{.*\}", gen, re.S)
        if m:
            try: pred = set(json.loads(m.group(0)).get("classes", []))
            except Exception: pass
        truth = set(r["meta"]["classes"])
        if pred == truth: exact += 1
        for c in truth:
            gt[c] += 1
            if c in pred: tp[c] += 1

    print("\n=== per-class SURFACE recall ===")
    for c in sorted(gt, key=lambda x: -gt[x]):
        print(f"  {c:24} {tp[c]}/{gt[c]}  recall={tp[c]/gt[c]:.2f}")
    print(f"\nexact-match (весь набор классов совпал): {exact}/{len(va_eval)} = {exact/len(va_eval):.2f}")
    json.dump({"exact": exact/len(va_eval), "n_eval": len(va_eval),
               "per_class": {c: [tp[c], gt[c]] for c in gt}},
              open("eval-surface.json", "w"), ensure_ascii=False, indent=2)
    print("метрики → eval-surface.json")


if __name__ == "__main__":
    main()
