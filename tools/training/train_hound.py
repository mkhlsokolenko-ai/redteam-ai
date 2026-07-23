#!/usr/bin/env python3
"""
Red Team AI — обучение Гончей v1 (QLoRA на Qwen2.5-Coder-3B-Instruct).

Запускается на облачном GPU (L4 24ГБ). Читает ~/data/{train,val}.jsonl (SFT messages).
Оверсэмплит vulnerable под дисбаланс, обучает LoRA-адаптер, затем eval на val с
per-class recall (главная метрика Гончей — recall).

Запуск (на сервере, в venv):  ~/rt/bin/python train_hound.py
Выход: ~/hound-v1-adapter/ (LoRA-адаптер, ~десятки МБ) + metrics в stdout/eval.json
"""
import json, random, re, collections, torch
from datasets import Dataset
from transformers import AutoTokenizer, AutoModelForCausalLM
from peft import LoraConfig
from trl import SFTTrainer, SFTConfig

MODEL = "Qwen/Qwen2.5-Coder-3B-Instruct"
random.seed(42)


def load(path):
    return [json.loads(l) for l in open(path, encoding="utf-8")]


def main():
    tr = load("data/train.jsonl")
    va = load("data/val.jsonl")
    # v2: ПЕР-КЛАССОВЫЙ ребаланс — каждый vuln-класс до ~TARGET (cap CAP× против
    # мемоизации тонких классов). safe оставляем как есть.
    TARGET, CAP = 90, 6
    safe = [r for r in tr if r["meta"]["label"] == "safe"]
    by_cls = collections.defaultdict(list)
    for r in tr:
        if r["meta"]["label"] == "vulnerable":
            by_cls[r["meta"]["class"]].append(r)
    os_vuln = []
    for c, rows in by_cls.items():
        reps = min(CAP, max(2, -(-TARGET // len(rows))))  # ceil, ≥2×
        os_vuln += rows * reps
    tr_os = safe + os_vuln
    random.shuffle(tr_os)
    print(f"train={len(tr)} → per-class rebalance (TARGET={TARGET},CAP={CAP}): "
          f"safe={len(safe)} vuln={len(os_vuln)} итого={len(tr_os)} | val={len(va)}")

    ds_tr = Dataset.from_list([{"messages": r["messages"]} for r in tr_os])

    tok = AutoTokenizer.from_pretrained(MODEL)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    # bf16 LoRA (без 4-bit): 3B ~6ГБ влезает в L4 24ГБ, matmul в разы быстрее bnb.
    model = AutoModelForCausalLM.from_pretrained(
        MODEL, dtype=torch.bfloat16, device_map="auto", attn_implementation="sdpa")

    lora = LoraConfig(r=16, lora_alpha=32, lora_dropout=0.05, task_type="CAUSAL_LM",
                      target_modules=["q_proj", "k_proj", "v_proj", "o_proj",
                                      "gate_proj", "up_proj", "down_proj"])
    cfg = SFTConfig(output_dir="hound-v2", num_train_epochs=3,
                    per_device_train_batch_size=4, gradient_accumulation_steps=2,
                    learning_rate=2e-4, warmup_ratio=0.03, lr_scheduler_type="cosine",
                    bf16=True, logging_steps=20, save_strategy="epoch",
                    max_length=1024, packing=False,   # packing без FA2 → контаминация; выкл
                    gradient_checkpointing=True,
                    gradient_checkpointing_kwargs={"use_reentrant": False},
                    report_to="none")
    trainer = SFTTrainer(model=model, args=cfg, train_dataset=ds_tr,
                         peft_config=lora, processing_class=tok)
    trainer.train()
    trainer.save_model("hound-v2-adapter")
    print("=== адаптер сохранён: hound-v2-adapter ===")

    # ---- EVAL на val: генерируем, парсим JSON, per-class recall ----
    model.eval()
    tp = collections.Counter()   # реальные vuln пойманы (по классу)
    real = collections.Counter()
    bin_tp = bin_fp = bin_fn = bin_tn = 0
    results = []
    for r in va:
        msgs = r["messages"]
        prompt = tok.apply_chat_template(msgs[:2], tokenize=False, add_generation_prompt=True)
        ids = tok(prompt, return_tensors="pt", truncation=True, max_length=1280).to(model.device)
        with torch.no_grad():
            out = model.generate(**ids, max_new_tokens=64, do_sample=False,
                                 pad_token_id=tok.pad_token_id)
        gen = tok.decode(out[0][ids.input_ids.shape[1]:], skip_special_tokens=True)
        m = re.search(r"\{.*\}", gen, re.S)
        pred_vuln, pred_cls = False, None
        if m:
            try:
                j = json.loads(m.group(0)); pred_vuln = bool(j.get("vulnerable")); pred_cls = j.get("class")
            except Exception:
                pass
        gt = r["meta"]; gt_vuln = gt["label"] == "vulnerable"; gt_cls = gt["class"]
        if gt_vuln:
            real[gt_cls] += 1
            if pred_vuln:
                bin_tp += 1
                if pred_cls == gt_cls:
                    tp[gt_cls] += 1
            else:
                bin_fn += 1
        else:
            if pred_vuln: bin_fp += 1
            else: bin_tn += 1

    prec = bin_tp / (bin_tp + bin_fp) if (bin_tp + bin_fp) else 0
    rec = bin_tp / (bin_tp + bin_fn) if (bin_tp + bin_fn) else 0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0
    print("\n=== EVAL (binary vuln/safe) ===")
    print(f"TP={bin_tp} FP={bin_fp} FN={bin_fn} TN={bin_tn}")
    print(f"precision={prec:.2f} recall={rec:.2f} F1={f1:.2f}")
    print("\n=== per-class recall (class-correct) ===")
    for c in sorted(real, key=lambda x: -real[x]):
        print(f"  {c:24} {tp[c]}/{real[c]}  recall={tp[c]/real[c]:.2f}")
    json.dump({"precision": prec, "recall": rec, "f1": f1,
               "per_class": {c: [tp[c], real[c]] for c in real}},
              open("eval-v2.json", "w"), ensure_ascii=False, indent=2)
    print("\nметрики → eval-v2.json")


if __name__ == "__main__":
    main()
