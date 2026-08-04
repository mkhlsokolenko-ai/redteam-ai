#!/usr/bin/env python3
"""Real-repo валидация Слоя-0: Semgrep-находки (path,class) → Верификатор-триаж на ЖИВЫХ файлах.
Вопрос: отсеет ли Верификатор безобидное большинство (588 кандидатов на реальных RAG-аппах)?
Выводит выживших per-class + сэмплы для ручной TP/FP-оценки. Ground-truth нет → мерим precision-поведение."""
import argparse, json, os, re, sys, time
import torch
from transformers import AutoTokenizer, AutoModelForCausalLM
from peft import PeftModel

VERIF_BASE = "Qwen/Qwen3-8B"
VERIF_SYS = (
    "Ты — верификатор уязвимостей. Тебе дают код. Определи, есть ли РЕАЛЬНАЯ уязвимость "
    "указанного типа, учитывая контекст (cross-file защиты, auth, проверку владельца, "
    "санитизацию, tenant-фильтр, egress данных). ФОРМАТ ОТВЕТА: ровно ОДИН валидный JSON-объект "
    "и НИЧЕГО больше. Начни с '{', поле \"vuln\" (true|false) ПЕРВЫМ, затем \"reason\" (<100 симв).")
VERIF_TAIL = ("\n\n=== ЗАДАЧА ===\nОтветь РОВНО одним JSON: {\"vuln\": true|false, \"reason\": \"<кратко>\"}")
CODE_EXT = (".py", ".ts", ".js", ".tsx", ".jsx", ".mjs")


def parse_vuln(out):
    t = re.sub(r"<think>.*?</think>", "", out, flags=re.S)
    for rx in (r'"vuln"\s*:\s*(true|false)', r'\b(true|false)\b'):
        m = re.search(rx, t, re.I)
        if m:
            return m.group(1).lower() == "true"
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--findings", default="realrepo_findings.json")
    ap.add_argument("--adapter", default="/root/RedTeam/verifier-8b-adapter-17cls")
    ap.add_argument("--out", default="data/bench/realrepo_triage.json")
    ap.add_argument("--batch", type=int, default=12)
    a = ap.parse_args()

    d = json.load(open(a.findings, encoding="utf-8"))
    pairs = {}
    for r in d.get("results", []):
        path = r["path"]
        if not path.endswith(CODE_EXT):
            continue
        cls = r.get("extra", {}).get("metadata", {}).get("class")
        if cls:
            pairs.setdefault((path, cls), r["start"]["line"])
    items = list(pairs.items())
    print(f"[triage] код-кандидатов (path,class)={len(items)} из {len(d.get('results',[]))} находок", file=sys.stderr)

    tok = AutoTokenizer.from_pretrained(VERIF_BASE)
    tok.padding_side = "left"
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    model = AutoModelForCausalLM.from_pretrained(VERIF_BASE, torch_dtype=torch.bfloat16,
                                                 device_map="auto", attn_implementation="sdpa")
    model = PeftModel.from_pretrained(model, a.adapter); model.eval()

    def build(cls, code):
        user = f"// класс-кандидат: {cls}\n" + (code or "")[:8000] + VERIF_TAIL
        msgs = [{"role": "system", "content": VERIF_SYS}, {"role": "user", "content": user}]
        try:
            return tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True, enable_thinking=False)
        except TypeError:
            return tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)

    surv = []
    import collections
    per = collections.Counter(); per_surv = collections.Counter()
    t0 = time.time()
    for i in range(0, len(items), a.batch):
        chunk = items[i:i + a.batch]
        prompts = []
        for (path, cls), line in chunk:
            try:
                code = open(path, encoding="utf-8", errors="ignore").read()
            except Exception:
                code = ""
            prompts.append(build(cls, code))
        enc = tok(prompts, return_tensors="pt", padding=True, truncation=True, max_length=4096).to(model.device)
        with torch.no_grad():
            gen = model.generate(**enc, max_new_tokens=24, do_sample=False, pad_token_id=tok.pad_token_id)
        outs = tok.batch_decode(gen[:, enc["input_ids"].shape[1]:], skip_special_tokens=True)
        for ((path, cls), line), o in zip(chunk, outs):
            per[cls] += 1
            if parse_vuln(o):
                per_surv[cls] += 1
                surv.append({"path": path.replace("realrepo/", ""), "line": line, "cls": cls})
        print(f"{i+len(chunk)}/{len(items)} {time.time()-t0:.0f}s", file=sys.stderr, flush=True)

    print(f"\n[triage] ВЫЖИЛО {len(surv)}/{len(items)} кандидатов")
    print("per-class (кандидатов → выжило после Верификатора):")
    for c in sorted(per):
        print(f"  {c:24} {per_surv[c]:>3}/{per[c]:<3}  ({100*per_surv[c]/max(1,per[c]):.0f}% прошли)")
    print("\n=== СЭМПЛЫ ВЫЖИВШИХ (ручная TP/FP-оценка) ===")
    for s in surv[:25]:
        print(f"  [{s['cls']:18}] {s['path'][:60]}:{s['line']}")
    json.dump({"n_candidates": len(items), "n_survivors": len(surv),
               "per_class": {c: [per_surv[c], per[c]] for c in per}, "survivors": surv},
              open(a.out, "w"), ensure_ascii=False, indent=1)


if __name__ == "__main__":
    main()
