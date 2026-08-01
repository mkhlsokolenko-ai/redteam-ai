#!/usr/bin/env python3
"""
Red Team AI — decode Гончая-адаптера по пулу кандидатов → {sha, pred:[classes]}.

Раунд B (FN-фильтр Кольца-1): чтобы найти МОДЕЛЬНЫЕ false-negatives (файлы, где детектор
флагнул дефицит-класс, а улучшенная Гончая его НЕ предсказала), нужно прогнать модель по
пулу и получить её предсказания. Этот файл = decode-проход (GPU, на боксе).

Промпт строится ТЕМ ЖЕ форматом, что трейн/eval (bd.to_sft(code,[])[:2]) — паритет с
train_hound_surface.py eval. Батч, left-pad, greedy, парс {"classes":[...]}.

Выход → select_ring1.py --preds preds.jsonl (FN = weak_class ∈ deficit И weak_class ∉ pred).

Запуск (на боксе, venv):
  .venv-train/bin/python tools/distill/decode_pool.py \
     --adapter hound-surface-adapter-v312ds-sonnet-r1 \
     --pool data/distill/candidates_ring1.jsonl --out data/distill/preds_r1.jsonl
"""
from __future__ import annotations
import json, re, sys, argparse, torch
from transformers import AutoTokenizer, AutoModelForCausalLM
from peft import PeftModel

sys.path.insert(0, "tools/training")
import build_surface_dataset_par as bd  # to_sft, MAX_CODE

MODEL = "Qwen/Qwen2.5-Coder-3B-Instruct"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--adapter", required=True, help="каталог LoRA-адаптера Гончей")
    ap.add_argument("--pool", required=True, help="jsonl {sha, code, ...}")
    ap.add_argument("--out", required=True, help="jsonl {sha, pred:[classes]}")
    ap.add_argument("--batch", type=int, default=16)
    ap.add_argument("--max-new", type=int, default=96)
    args = ap.parse_args()

    rows = [json.loads(l) for l in open(args.pool, encoding="utf-8") if l.strip()]
    done = set()
    try:
        for l in open(args.out, encoding="utf-8"):
            l = l.strip()
            if l:
                done.add(json.loads(l)["sha"])
    except FileNotFoundError:
        pass
    todo = [r for r in rows if r.get("sha") and r["sha"] not in done and r.get("code")]
    print(f"[decode] пул {len(rows)}  уже {len(done)}  к декоду {len(todo)}", file=sys.stderr, flush=True)
    if not todo:
        return

    tok = AutoTokenizer.from_pretrained(MODEL)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    tok.padding_side = "left"
    base = AutoModelForCausalLM.from_pretrained(
        MODEL, dtype=torch.bfloat16, device_map="auto", attn_implementation="sdpa")
    model = PeftModel.from_pretrained(base, args.adapter)
    model.eval()

    w = open(args.out, "a", encoding="utf-8")
    for s in range(0, len(todo), args.batch):
        chunk = todo[s:s + args.batch]
        prompts = [tok.apply_chat_template(
            bd.to_sft((r.get("code") or "")[:bd.MAX_CODE], [])["messages"][:2],
            tokenize=False, add_generation_prompt=True) for r in chunk]
        enc = tok(prompts, return_tensors="pt", padding=True, truncation=True,
                  max_length=1024).to(model.device)
        with torch.no_grad():
            out = model.generate(**enc, max_new_tokens=args.max_new, do_sample=False,
                                 pad_token_id=tok.pad_token_id)
        gens = tok.batch_decode(out[:, enc.input_ids.shape[1]:], skip_special_tokens=True)
        for r, gen in zip(chunk, gens):
            pred = []
            m = re.search(r"\{.*\}", gen, re.S)
            if m:
                try:
                    pred = list(json.loads(m.group(0)).get("classes", []))
                except Exception:
                    pass
            w.write(json.dumps({"sha": r["sha"], "pred": pred}, ensure_ascii=False) + "\n")
        w.flush()
        if (s // args.batch) % 10 == 0 or s + args.batch >= len(todo):
            print(f"[decode] {min(s + args.batch, len(todo))}/{len(todo)}", file=sys.stderr, flush=True)
    w.close()
    print(f"[decode] ГОТОВО → {args.out}", file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
