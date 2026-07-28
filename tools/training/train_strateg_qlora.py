#!/usr/bin/env python3
"""
Red Team AI — QLoRA-дообучение Стратега-32B (второй судья каскада) на CONFIRMED-корпусе.

Вход: data/training/strateg_train.jsonl + strateg_val.jsonl (SFT messages), собраны
      `build_strateg_corpus.py`. Формат ПАРИТЕТЕН боевому /judge (serve_strateg_deepseek.SYS):
      system=инструкция Стратега(+класс), user=bundle[:12000], assistant=JSON-вердикт.

QLoRA: база грузится в 4-bit (nf4, double-quant), обучаются только LoRA-адаптеры →
      32B влезает на 2×A6000 (96ГБ, tensor auto-shard через device_map). Compute — bf16.

⚠️ АНТИ-КОЛЛАПС: корпус трейсов = чистые ПОЗИТИВЫ (vuln=true). Обучение только на них
      схлопывает судью в «всё уязвимо». Перед боевым прогоном добавить негативы
      (REFUTED-кейсы vuln=false) — иначе eval ниже покажет vuln_true_rate≈1.00 (сигнал коллапса).

Запуск на арендованном боксе (в venv с CUDA):
  python tools/training/train_strateg_qlora.py \
      --model Qwen/Qwen3-32B --epochs 2 --max-length 4096 --out data/models/strateg-32b-adapter
Выход: <out>/ (адаптер) + <out>/eval-strateg.json
"""
from __future__ import annotations
import argparse, json, re
from pathlib import Path

import torch
from datasets import Dataset
from transformers import AutoTokenizer, AutoModelForCausalLM, BitsAndBytesConfig
from peft import LoraConfig, prepare_model_for_kbit_training
from trl import SFTTrainer, SFTConfig

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "data" / "training"


def load(p: Path) -> list[dict]:
    return [json.loads(l) for l in open(p, encoding="utf-8") if l.strip()]


def main():
    ap = argparse.ArgumentParser()
    # База под QLoRA = bf16-веса Qwen3-32B (НЕ FP8 — FP8 только для vLLM-инференса на clare).
    ap.add_argument("--model", default="Qwen/Qwen3-32B",
                    help="HF-id базовой модели (грузится в 4-bit)")
    ap.add_argument("--out", default=str(ROOT / "data" / "models" / "strateg-32b-adapter"))
    ap.add_argument("--epochs", type=float, default=2.0)
    ap.add_argument("--max-length", type=int, default=4096,
                    help="bundle до 12000 симв ≈ 4k токенов; режет VRAM — понижай при OOM")
    ap.add_argument("--lr", type=float, default=1e-4)      # ниже, чем у 3B (2e-4) — 32B стабильнее
    ap.add_argument("--batch", type=int, default=1)
    ap.add_argument("--grad-accum", type=int, default=16)  # эфф. batch = 16
    ap.add_argument("--lora-r", type=int, default=16)
    ap.add_argument("--eval-n", type=int, default=120, help="сколько val-примеров прогнать в eval")
    ap.add_argument("--bits", type=int, default=8, choices=[4, 8],
                    help="битность базы: 8=int8 (точнее, ~32GB VRAM под 32B), 4=nf4-QLoRA (~18GB)")
    args = ap.parse_args()

    tr = load(DATA / "strateg_train.jsonl")
    va = load(DATA / "strateg_val.jsonl")
    print(f"train={len(tr)} val={len(va)} | модель={args.model} {args.bits}-bit LoRA")
    if not tr:
        raise SystemExit("пустой train — сначала запусти build_strateg_corpus.py")
    ds = Dataset.from_list([{"messages": r["messages"]} for r in tr])

    tok = AutoTokenizer.from_pretrained(args.model)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token

    if args.bits == 8:
        bnb = BitsAndBytesConfig(load_in_8bit=True)          # int8: точнее, ~32GB VRAM под 32B
    else:
        bnb = BitsAndBytesConfig(                            # nf4-QLoRA: ~18GB VRAM
            load_in_4bit=True, bnb_4bit_quant_type="nf4",
            bnb_4bit_compute_dtype=torch.bfloat16, bnb_4bit_use_double_quant=True)
    model = AutoModelForCausalLM.from_pretrained(
        args.model, quantization_config=bnb, device_map="auto",
        dtype=torch.bfloat16, attn_implementation="sdpa")
    model = prepare_model_for_kbit_training(model, use_gradient_checkpointing=True)

    lora = LoraConfig(r=args.lora_r, lora_alpha=args.lora_r * 2, lora_dropout=0.05,
                      task_type="CAUSAL_LM",
                      target_modules=["q_proj", "k_proj", "v_proj", "o_proj",
                                      "gate_proj", "up_proj", "down_proj"])
    cfg = SFTConfig(
        output_dir=str(Path(args.out).with_suffix("")) + "-ckpt",
        num_train_epochs=args.epochs,
        per_device_train_batch_size=args.batch, gradient_accumulation_steps=args.grad_accum,
        learning_rate=args.lr, warmup_ratio=0.03, lr_scheduler_type="cosine",
        bf16=True, logging_steps=10, save_strategy="epoch",
        max_length=args.max_length, packing=False,
        gradient_checkpointing=True, gradient_checkpointing_kwargs={"use_reentrant": False},
        optim="paged_adamw_8bit", report_to="none")
    trainer = SFTTrainer(model=model, args=cfg, train_dataset=ds,
                         peft_config=lora, processing_class=tok)
    trainer.train()
    trainer.save_model(args.out)
    print(f"=== адаптер сохранён: {args.out} ===")

    # ---- EVAL: валидный ли JSON, доля vuln=true (детектор коллапса), есть ли attack_chain ----
    model.eval()
    va_eval = va[:args.eval_n]
    print(f"eval на {len(va_eval)} val-примерах")
    ok_json = vuln_true = has_chain = 0
    for r in va_eval:
        msgs = r["messages"]
        prompt = tok.apply_chat_template(msgs[:2], tokenize=False, add_generation_prompt=True)
        ids = tok(prompt, return_tensors="pt", truncation=True,
                  max_length=args.max_length).to(model.device)
        with torch.no_grad():
            out = model.generate(**ids, max_new_tokens=256, do_sample=False,
                                 pad_token_id=tok.pad_token_id)
        gen = tok.decode(out[0][ids.input_ids.shape[1]:], skip_special_tokens=True)
        m = re.search(r"\{.*\}", gen, re.S)
        if not m:
            continue
        try:
            v = json.loads(m.group(0))
        except Exception:
            continue
        ok_json += 1
        if v.get("vuln") is True:
            vuln_true += 1
        if v.get("attack_chain"):
            has_chain += 1

    n = max(1, len(va_eval))
    rate = vuln_true / max(1, ok_json)
    print("\n=== EVAL Стратега ===")
    print(f"  валидный JSON:     {ok_json}/{n} = {ok_json/n:.2f}")
    print(f"  vuln=true доля:    {rate:.2f}   {'⚠️ КОЛЛАПС (нет негативов)' if rate > 0.95 else 'ok'}")
    print(f"  с attack_chain:    {has_chain}/{ok_json}")
    json.dump({"n_eval": len(va_eval), "json_valid": ok_json,
               "vuln_true_rate": rate, "has_chain": has_chain,
               "collapse_warning": rate > 0.95},
              open(Path(args.out) / "eval-strateg.json", "w"), ensure_ascii=False, indent=2)
    print(f"метрики → {args.out}/eval-strateg.json")


if __name__ == "__main__":
    main()
