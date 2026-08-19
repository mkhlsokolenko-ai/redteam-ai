#!/usr/bin/env python3
"""
Red Team AI — H1/v3: обучение Гончей на SURFACE-таргет (мульти-лейбл).

Гончая учится детектить ПОВЕРХНОСТЬ (какие классы-кандидаты присутствуют), а не vuln/safe.
Данные: surface_train/val.jsonl (SFT messages, assistant = {"classes":[...]}).
bf16 LoRA на Qwen2.5-Coder-3B. Eval — per-class surface recall (предсказал ли класс, когда он в gt).

Запуск (на сервере в venv):  ~/rt/bin/python train_hound_surface.py
Выход: ~/hound-surface-adapter/ + eval-surface.json
"""
import json, re, collections, argparse, torch
from datasets import Dataset
from transformers import AutoTokenizer, AutoModelForCausalLM
from peft import LoraConfig
from trl import SFTTrainer, SFTConfig

import os
# База параметризуется через env HOUND_BASE (дефолт = Qwen-3B baseline → honest ablation).
# Смена базы (напр. Mistral-7B) = ЕДИНСТВЕННАЯ переменная при неизменных корпусе/гиперпараметрах.
MODEL = os.environ.get("HOUND_BASE", "Qwen/Qwen2.5-Coder-3B-Instruct")


def load(p): return [json.loads(l) for l in open(p, encoding="utf-8")]


def main():
    # пути параметризованы: дефолты = baseline (v3.1.1) → honest ablation сохранён;
    # Фаза-2 запускается с --train dis-corpus --out hound-surface-adapter-v312ds-sonnet.
    ap = argparse.ArgumentParser()
    ap.add_argument("--train", default="data/training/surface_train.jsonl")
    ap.add_argument("--val", default="data/training/surface_val.jsonl")
    ap.add_argument("--out", default="hound-surface-adapter", help="каталог адаптера")
    ap.add_argument("--eval-out", default="eval-surface.json")
    ap.add_argument("--epochs", type=float, default=5, help="эпох (5=baseline; 2-3 против переобуч/precision-коллапса)")
    ap.add_argument("--lora-r", type=int, default=32, help="LoRA rank (v3.1.1 baseline=16!)")
    ap.add_argument("--lora-alpha", type=int, default=64, help="LoRA alpha (v3.1.1 baseline=32!)")
    ap.add_argument("--batch", type=int, default=8, help="per_device batch (для крупных баз снижать)")
    ap.add_argument("--accum", type=int, default=1, help="grad accumulation (эфф.батч=batch*accum)")
    ap.add_argument("--grad-ckpt", action="store_true", help="gradient checkpointing (память крупных баз)")
    ap.add_argument("--lr", type=float, default=2e-4, help="learning rate (долив с прод-адаптера → ниже, напр. 5e-5)")
    ap.add_argument("--resume-adapter", default="", help="ДОЛИВ: стартовать НЕ с базы, а с существующего "
                    "адаптера (напр. прод v312ds) и дообучить его на курированных данных. Пусто = свежий LoRA.")
    args = ap.parse_args()
    args.resume_adapter = (args.resume_adapter or "").strip()   # трейлинг \n/пробел из env-проброса → битый путь peft
    # АДАПТИВ ПОД VRAM: рецепт (batch 8, grad_ckpt off) настроен на 96GB Blackwell → на 24-32GB OOM.
    # Сохраняем эффективный батч (batch*accum), но дробим + включаем grad-checkpointing на малых картах.
    try:
        vram_gb = torch.cuda.get_device_properties(0).total_memory / (1024 ** 3)
    except Exception:
        vram_gb = 999
    if vram_gb < 40:
        eff = max(1, args.batch * args.accum)
        args.batch = 1 if vram_gb < 28 else 2
        args.accum = max(1, eff // args.batch)
        args.grad_ckpt = True
        print(f"[trainer] VRAM {vram_gb:.0f}GB < 40 → batch={args.batch} accum={args.accum} "
              f"grad_ckpt=on (эфф.батч {args.batch*args.accum})", flush=True)
    tr = load(args.train)
    va = load(args.val)
    print(f"train={len(tr)} val={len(va)}  [{args.train}]")
    ds = Dataset.from_list([{"messages": r["messages"]} for r in tr])

    tok = AutoTokenizer.from_pretrained(MODEL, trust_remote_code=True)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    try:
        model = AutoModelForCausalLM.from_pretrained(
            MODEL, dtype=torch.bfloat16, device_map="auto", trust_remote_code=True,
            attn_implementation="sdpa")
    except Exception:
        model = AutoModelForCausalLM.from_pretrained(
            MODEL, dtype=torch.bfloat16, device_map="auto", trust_remote_code=True)

    if args.resume_adapter:                       # ДОЛИВ: продолжаем СУЩЕСТВУЮЩИЙ адаптер (прод), не свежий LoRA
        from peft import PeftModel
        model = PeftModel.from_pretrained(model, args.resume_adapter, is_trainable=True)
        peft_cfg = None                           # адаптер уже на модели → SFTTrainer не создаёт новый
        print(f"[trainer] ДОЛИВ с адаптера {args.resume_adapter} (LR={args.lr}) — не свежий LoRA", flush=True)
    else:
        peft_cfg = LoraConfig(r=args.lora_r, lora_alpha=args.lora_alpha, lora_dropout=0.05, task_type="CAUSAL_LM",
                              target_modules=["q_proj", "k_proj", "v_proj", "o_proj",
                                              "gate_proj", "up_proj", "down_proj"])
    # 96ГБ Blackwell + 3B LoRA → VRAM в избытке. Ускорение БЕЗ смены динамики обучения:
    #  - эффективный батч сохранён = 8 (per_device 8 × accum 1 == прежние 4×2), LR/шаги те же;
    #  - per_device 4→8: крупнее/меньше форвардов → лучше утилизация GPU (была ~32%);
    #  - gradient_checkpointing OFF: не нужен при таком запасе VRAM, снимает ~25-30% пересчёта;
    #  - dataloader_num_workers: 16 простаивавших ядер EPYC кормят GPU без затыка.
    cfg_kwargs = dict(output_dir=args.out + "-ckpt", num_train_epochs=args.epochs,
                      per_device_train_batch_size=args.batch, gradient_accumulation_steps=args.accum,
                      learning_rate=args.lr, warmup_ratio=0.03, lr_scheduler_type="cosine",
                      bf16=True, logging_steps=25, save_strategy="epoch",
                      max_length=1024, packing=False,
                      gradient_checkpointing=args.grad_ckpt,
                      gradient_checkpointing_kwargs={"use_reentrant": False},  # PEFT+ckpt: иначе no-grad-input
                      dataloader_num_workers=8,
                      report_to="none")
    if args.grad_ckpt and hasattr(model, "enable_input_require_grads"):
        model.enable_input_require_grads()   # PEFT+grad-ckpt: вход должен требовать градиент
    # РОБАСТНОСТЬ к API-дрейфу trl/transformers (свежий бокс): SFTConfig может не принять новые/старые
    # опц. kwargs (warmup_ratio/max_length/packing/…) → авто-стрип неподдерживаемого до успешной сборки.
    import re as _re
    while True:
        try:
            cfg = SFTConfig(**cfg_kwargs); break
        except TypeError as _e:
            _m = _re.search(r"unexpected keyword argument '(\w+)'", str(_e))
            if _m and _m.group(1) in cfg_kwargs:
                print(f"[trainer] SFTConfig не принимает '{_m.group(1)}' — убираю (API-дрейф)", flush=True)
                cfg_kwargs.pop(_m.group(1)); continue
            raise
    # SFTTrainer: старый trl хочет tokenizer=, новый — processing_class=
    try:
        trainer = SFTTrainer(model=model, args=cfg, train_dataset=ds, peft_config=peft_cfg, processing_class=tok)
    except TypeError:
        trainer = SFTTrainer(model=model, args=cfg, train_dataset=ds, peft_config=peft_cfg, tokenizer=tok)
    trainer.train()
    trainer.save_model(args.out)
    print(f"=== адаптер: {args.out} ===")

    # ---- EVAL: per-class surface recall (стратифицированная подвыборка ~800, БАТЧ) ----
    model.eval()
    tok.padding_side = "left"   # left-pad для батч-генерации
    step = max(1, len(va) // 800)
    va_eval = va[::step]
    EVAL_BS = 16
    print(f"eval на {len(va_eval)} из {len(va)} val-примеров (stride={step}, batch={EVAL_BS})")
    tp = collections.Counter(); gt = collections.Counter()
    exact = 0
    for s in range(0, len(va_eval), EVAL_BS):
        chunk = va_eval[s:s + EVAL_BS]
        prompts = [tok.apply_chat_template(r["messages"][:2], tokenize=False,
                                           add_generation_prompt=True) for r in chunk]
        enc = tok(prompts, return_tensors="pt", padding=True, truncation=True,
                  max_length=1024).to(model.device)
        with torch.no_grad():
            out = model.generate(**enc, max_new_tokens=96, do_sample=False, pad_token_id=tok.pad_token_id)
        in_len = enc.input_ids.shape[1]
        gens = tok.batch_decode(out[:, in_len:], skip_special_tokens=True)
        for r, gen in zip(chunk, gens):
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
              open(args.eval_out, "w"), ensure_ascii=False, indent=2)
    print(f"метрики → {args.eval_out}")


if __name__ == "__main__":
    main()
