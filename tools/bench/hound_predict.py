#!/usr/bin/env python3
"""
Red Team AI — ЭМИТТЕР предсказаний Гончей на ЛЮБОМ тест-сете в формат доски
`bench_models.py --pred-file` (тот же скорер, что у конкурентов Opus/GPT/DeepSeek).

Зачем: чтобы поставить НАШУ строку (Red_Team) на ОДНУ доску с внешними моделями,
строго сопоставимо. Гончая — fine-tuned гейт, поэтому промпт у неё СВОЙ (терсовый
system из обучения + сырой код), в отличие от zero-shot конкурентов (им даётся полная
таксономия). Это осознанный home-advantage — фиксируется в отчёте, не скрывается.

Инференс = БАЙТ-В-БАЙТ как в bench_hound.run_eval (та же база, chat_template по
messages[:2], max_new=96, greedy, left-pad батч, парс {"classes":[...]}).

Ключ предсказания = sha256(code) — идентично bench_models.load_test для {code,classes},
поэтому pred-file матчится к holdout один-в-один.

Пример (на боксе, venv .venv-train):
  python tools/bench/hound_predict.py --adapter hound-surface-adapter \
      --test data/bench/holdout.draft.jsonl --out data/bench/models/redteam-v312ds.pred.jsonl
  # затем скор тем же скорером, что у конкурентов:
  python tools/bench/bench_models.py --pred-file data/bench/models/redteam-v312ds.pred.jsonl \
      --test data/bench/holdout.draft.jsonl --tag Red_Team-v312ds --out data/bench/models/
"""
from __future__ import annotations
import argparse, hashlib, json, re, sys
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

MODEL = __import__("os").environ.get("HOUND_BASE", "Qwen/Qwen2.5-Coder-3B-Instruct")  # база из env (7B/Mistral-бенчи)
# фолбэк-SYSTEM (совпадает с корпусом); по умолчанию берём байт-в-байт из --sys-ref
SYS_FALLBACK = ('Ты — детектор ПОВЕРХНОСТИ уязвимостей в vibe-coded коде. По фрагменту '
                'определи, какие классы уязвимой поверхности в нём присутствуют (не '
                'обязательно эксплуатируемые — это решит другой агент). Ответ строго '
                'JSON: {"classes": [<список class_id или пусто>]}.')


def sha(s: str) -> str:
    return hashlib.sha256((s or "").strip().encode("utf-8", "ignore")).hexdigest()


def _parse_pred(gen: str) -> list:
    m = re.search(r"\{.*\}", gen, re.S)
    if m:
        try:
            return list(json.loads(m.group(0)).get("classes", []))
        except Exception:
            pass
    return []


def load_test(path: str):
    """Возвращает [(key=sha(code), code)] — код в raw-виде, как в USER-сообщении."""
    out = []
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if not line:
            continue
        r = json.loads(line)
        if "messages" in r:
            code = r["messages"][1]["content"]
        else:
            code = r.get("code", "")
        out.append((sha(code), code))
    return out


def sys_prompt(ref: str) -> str:
    try:
        r = json.loads(open(ref, encoding="utf-8").readline())
        if "messages" in r and r["messages"][0]["role"] == "system":
            return r["messages"][0]["content"]
    except Exception:
        pass
    return SYS_FALLBACK


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--adapter", required=True, help="LoRA-адаптер Гончей (или BASE)")
    ap.add_argument("--test", required=True, help="тест-сет ({code,classes} или messages+meta)")
    ap.add_argument("--out", required=True, help="pred-file jsonl {key, classes}")
    ap.add_argument("--sys-ref", default="data/training/surface_val.jsonl",
                    help="откуда взять байт-в-байт system-промпт обучения")
    ap.add_argument("--batch", type=int, default=16)
    ap.add_argument("--max-new", type=int, default=96)
    args = ap.parse_args()

    import torch
    from transformers import AutoTokenizer, AutoModelForCausalLM
    from peft import PeftModel

    SYS = sys_prompt(args.sys_ref)
    items = load_test(args.test)
    tok = AutoTokenizer.from_pretrained(MODEL, trust_remote_code=True)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    tok.padding_side = "left"
    try:
        base = AutoModelForCausalLM.from_pretrained(
            MODEL, dtype=torch.bfloat16, device_map="auto", trust_remote_code=True,
            attn_implementation="sdpa")
    except Exception:
        base = AutoModelForCausalLM.from_pretrained(
            MODEL, dtype=torch.bfloat16, device_map="auto", trust_remote_code=True)
    model = PeftModel.from_pretrained(base, args.adapter) if args.adapter and args.adapter != "BASE" else base
    model.eval()
    print(f"[predict] adapter={args.adapter} test={args.test} n={len(items)} batch={args.batch}")

    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    done = 0
    with open(args.out, "w", encoding="utf-8") as o:
        for s in range(0, len(items), args.batch):
            chunk = items[s:s + args.batch]
            prompts = [tok.apply_chat_template(
                [{"role": "system", "content": SYS}, {"role": "user", "content": code}],
                tokenize=False, add_generation_prompt=True) for _, code in chunk]
            enc = tok(prompts, return_tensors="pt", padding=True, truncation=True,
                      max_length=1024).to(model.device)
            with torch.no_grad():
                out = model.generate(**enc, max_new_tokens=args.max_new, do_sample=False,
                                     pad_token_id=tok.pad_token_id)
            in_len = enc.input_ids.shape[1]
            gens = tok.batch_decode(out[:, in_len:], skip_special_tokens=True)
            for (key, _), gen in zip(chunk, gens):
                o.write(json.dumps({"key": key, "classes": _parse_pred(gen)}, ensure_ascii=False) + "\n")
            done += len(chunk)
            if done % 96 < args.batch:
                print(f"  …{done}/{len(items)}", file=sys.stderr)
    print(f"[predict] → {args.out}  (n={done})")


if __name__ == "__main__":
    main()
