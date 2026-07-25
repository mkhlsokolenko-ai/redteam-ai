#!/usr/bin/env python3
"""
Red Team AI — дообучение Qwen-8B-верификатора (стадия 1 Исполнителя), QLoRA на L4.

Обучаем малый верификатор (боевой = Qwen-8B) на gold-anchored корпусе:
Слой 1 (execution-verified, объективные метки) + сбалансированный Слой 2 (реальные bundles).
Формат: (код/bundle -> {"vuln": bool, "reason": ...}).

4-bit QLoRA (bitsandbytes nf4) чтобы 8B влез в 23GB L4. LoRA на attn+mlp.
Eval: verdict-accuracy на val (парсим vuln из сгенерированного JSON).

Вход (на сервере): ~/verifier_train.jsonl, ~/verifier_val.jsonl
Выход: ~/verifier-8b-adapter/ + ~/eval-verifier.json
Запуск (L4): ~/rt/bin/python train_verifier.py
"""
import json, re, torch
from datasets import Dataset
from transformers import (AutoTokenizer, AutoModelForCausalLM, BitsAndBytesConfig)
from peft import LoraConfig, prepare_model_for_kbit_training, PeftModel
from trl import SFTTrainer, SFTConfig

MODEL = "Qwen/Qwen3-8B"


def load(p):
    return [json.loads(l) for l in open(p, encoding="utf-8") if l.strip()]


def parse_vuln(out):
    """Мягкий парсинг вердикта: JSON -> "vuln":bool -> первый true/false. None если нет."""
    m = re.search(r'"vuln"\s*:\s*(true|false)', out)
    if m:
        return m.group(1) == "true"
    m = re.search(r'\bvuln\b["\']?\s*[:=]\s*(true|false)', out, re.I)
    if m:
        return m.group(1).lower() == "true"
    m = re.search(r'\b(true|false)\b', out)  # последняя страховка: первый булев
    if m:
        return m.group(1) == "true"
    return None


def main():
    tr = load("verifier_train.jsonl")
    va = load("verifier_val.jsonl")
    print(f"train={len(tr)} val={len(va)}", flush=True)

    tok = AutoTokenizer.from_pretrained(MODEL)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token

    bnb = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",
                             bnb_4bit_compute_dtype=torch.bfloat16,
                             bnb_4bit_use_double_quant=True)
    model = AutoModelForCausalLM.from_pretrained(
        MODEL, quantization_config=bnb, device_map="auto",
        attn_implementation="sdpa", dtype=torch.bfloat16)
    model = prepare_model_for_kbit_training(model)

    lora = LoraConfig(r=16, lora_alpha=32, lora_dropout=0.05, task_type="CAUSAL_LM",
                      target_modules=["q_proj", "k_proj", "v_proj", "o_proj",
                                      "gate_proj", "up_proj", "down_proj"])

    ds = Dataset.from_list([{"messages": r["messages"]} for r in tr])
    cfg = SFTConfig(output_dir="verifier-8b", num_train_epochs=3,
                    per_device_train_batch_size=1, gradient_accumulation_steps=8,
                    learning_rate=2e-4, bf16=True, logging_steps=10,
                    gradient_checkpointing=True, save_strategy="no",
                    max_length=3072, report_to=[])
    trainer = SFTTrainer(model=model, args=cfg, train_dataset=ds,
                         peft_config=lora, processing_class=tok)
    trainer.train()
    trainer.save_model("verifier-8b-adapter")
    print("адаптер сохранён -> verifier-8b-adapter/", flush=True)

    # eval: verdict-accuracy на val И held-out тесте (только реальные)
    model.eval()

    def evaluate(rows):
        tp = tn = fp = fn = bad = 0
        for r in rows:
            msgs = r["messages"][:2]  # system+user
            gt = json.loads(r["messages"][2]["content"])["vuln"]
            prompt = tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)
            ids = tok(prompt, return_tensors="pt", truncation=True, max_length=3072).to(model.device)
            with torch.no_grad():
                g = model.generate(**ids, max_new_tokens=128, do_sample=False,
                                   pad_token_id=tok.pad_token_id)
            out = tok.decode(g[0][ids.input_ids.shape[1]:], skip_special_tokens=True)
            pred = parse_vuln(out)
            if pred is None:
                bad += 1; continue
            if gt and pred: tp += 1
            elif gt and not pred: fn += 1
            elif not gt and pred: fp += 1
            else: tn += 1
        n = tp + tn + fp + fn
        return {"n": len(rows), "parsed": n, "unparsed": bad,
                "accuracy": round((tp+tn)/n, 3) if n else 0,
                "precision": round(tp/(tp+fp), 3) if (tp+fp) else 0,
                "recall": round(tp/(tp+fn), 3) if (tp+fn) else 0,
                "tp": tp, "tn": tn, "fp": fp, "fn": fn}

    res = {"val": evaluate(va)}
    print("EVAL val:", json.dumps(res["val"], ensure_ascii=False), flush=True)
    try:
        te = load("verifier_test.jsonl")
        res["test_heldout_real"] = evaluate(te)
        print("EVAL test (held-out реальные):", json.dumps(res["test_heldout_real"], ensure_ascii=False), flush=True)
    except FileNotFoundError:
        print("verifier_test.jsonl нет — тест пропущен", flush=True)
    json.dump(res, open("eval-verifier.json", "w"), ensure_ascii=False, indent=2)


if __name__ == "__main__":
    main()
