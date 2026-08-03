#!/usr/bin/env python3
"""
Red Team AI — Фаза 2: полный каскад на held-out, ПОСНИППЕТНО.

Гончая (surface pred) — уже посчитана (pred-<tag>.jsonl). Здесь прогоняем то, что
ворота ПРОПУСТИЛИ, через двух независимых судей и смотрим, чистит ли каскад LOAD,
не убивая RECALL. Каскад умеет только ОТСЕИВАТЬ — recall-потолок задан воротами.

Три стадии (по одной модели в память за раз — избегаем 32B+8B одновременно):
  --stage strateg  : Qwen3-32B + strateg-адаптер, класс-условный verdict (SYS_VERDICT,
                     паритет с tools/distill/strateg_label). Выживают {vuln:true}.
  --stage verifier : Qwen3-8B + verifier-17cls, второй независимый судья (SYSTEM+TAIL,
                     паритет с serve_verifier). Выживают {vuln:true}.
  --stage assemble : собрать финальный pred-file {key, classes=[выжившие]} для bench_models.

Каждая пара (snippet, предсказанный_класс) судится отдельно. Resume по (key|cls).
"""
from __future__ import annotations
import argparse, hashlib, json, sys, time
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

# ── Стратег: класс-условный verdict-only (ПАРИТЕТ tools/distill/strateg_label.SYS_VERDICT) ──
STRATEG_BASE = "Qwen/Qwen3-32B"
STRATEG_ADAPTER = "data/models/strateg-32b-adapter"
STRATEG_SYS = (
    "Ты — Стратег AppSec (второй независимый судья каскада). Дают целевой файл + окружение. "
    "Класс-кандидат: {cls}. Реально ли это уязвимость ИМЕННО данного класса? Учитывай окружение "
    "и поток (cross-file защиты, auth, noindex, шифрование, проверку владельца, egress). "
    "Ответь строго ОДНИМ JSON и ничего больше: {{\"vuln\": true}} или {{\"vuln\": false}}."
)

# ── Верификатор: SYSTEM+TAIL (ПАРИТЕТ tools/executor/serve_verifier) ──
VERIF_BASE = "Qwen/Qwen3-8B"
VERIF_ADAPTER = "data/models/verifier-8b-adapter-17cls"
VERIF_SYS = (
    "Ты — верификатор уязвимостей. Тебе дают код (иногда со звеньями потока данных и "
    "окружением). Определи, есть ли РЕАЛЬНАЯ уязвимость указанного типа, учитывая контекст "
    "(cross-file защиты, auth, noindex, шифрование, проверку владельца, egress данных). "
    "ФОРМАТ ОТВЕТА: ровно ОДИН валидный JSON-объект и НИЧЕГО больше. Начни с символа '{', "
    "поле \"vuln\" (true|false) ПЕРВЫМ, затем \"reason\" (максимум 100 символов). "
    "Без markdown, без ```, без текста вне JSON. Пример: {\"vuln\": true, \"reason\": \"...\"}")
VERIF_TAIL = ("\n\n=== ЗАДАЧА ===\nНа основе кода выше ответь РОВНО одним JSON-объектом "
              "и ничем больше: {\"vuln\": true|false, \"reason\": \"<кратко>\"}")

import re
def parse_vuln(out: str):
    t = re.sub(r"<think>.*?</think>", "", out, flags=re.S)
    for rx in (r'"vuln"\s*:\s*(true|false)', r'\bvuln\b["\']?\s*[:=]\s*(true|false)', r'\b(true|false)\b'):
        m = re.search(rx, t, re.I)
        if m:
            return m.group(1).lower() == "true"
    return None


def sha(s: str) -> str:
    return hashlib.sha256((s or "").strip().encode("utf-8", "ignore")).hexdigest()


def load_code_map(heldout: str):
    m = {}
    for line in open(heldout, encoding="utf-8"):
        line = line.strip()
        if not line:
            continue
        r = json.loads(line)
        code = r.get("code") if "code" in r else r["messages"][1]["content"]
        m[sha(code)] = code
    return m


def load_done(out_path: Path):
    done = set()
    if out_path.exists():
        for line in open(out_path, encoding="utf-8"):
            try:
                r = json.loads(line)
                done.add((r["key"], r["cls"]))
            except Exception:
                continue
    return done


def build_pairs_from_pred(pred_path, code_map):
    pairs = []
    for line in open(pred_path, encoding="utf-8"):
        line = line.strip()
        if not line:
            continue
        r = json.loads(line)
        key = r.get("key") or r.get("sha")
        for cls in r.get("classes", []):
            if key in code_map:
                pairs.append((key, cls, code_map[key]))
    return pairs


def build_pairs_from_survivors(in_path, code_map):
    pairs = []
    for line in open(in_path, encoding="utf-8"):
        line = line.strip()
        if not line:
            continue
        r = json.loads(line)
        if r.get("vuln") and r["key"] in code_map:
            pairs.append((r["key"], r["cls"], code_map[r["key"]]))
    return pairs


def run_stage(stage, pairs, out_path, batch, max_len, max_new):
    import torch
    from transformers import AutoTokenizer, AutoModelForCausalLM
    from peft import PeftModel

    if stage == "strateg":
        base, adapter, sys_tmpl, code_cap = STRATEG_BASE, STRATEG_ADAPTER, STRATEG_SYS, 12000
    else:
        base, adapter, sys_tmpl, code_cap = VERIF_BASE, VERIF_ADAPTER, VERIF_SYS, 8000

    done = load_done(out_path)
    todo = [p for p in pairs if (p[0], p[1]) not in done]
    print(f"[{stage}] пар всего={len(pairs)} уже={len(done)} к разметке={len(todo)}", file=sys.stderr, flush=True)
    if not todo:
        return

    print(f"[{stage}] грузим {base} + адаптер…", file=sys.stderr, flush=True)
    tok = AutoTokenizer.from_pretrained(base)
    tok.padding_side = "left"
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    model = AutoModelForCausalLM.from_pretrained(base, torch_dtype=torch.bfloat16,
                                                 device_map="auto", attn_implementation="sdpa")
    model = PeftModel.from_pretrained(model, adapter)
    model.eval()
    print(f"[{stage}] готово", file=sys.stderr, flush=True)

    def build_prompt(cls, code):
        if stage == "strateg":
            msgs = [{"role": "system", "content": sys_tmpl.format(cls=cls)},
                    {"role": "user", "content": (code or "")[:code_cap]}]
        else:
            user = f"// класс-кандидат: {cls}\n" + (code or "")[:code_cap] + VERIF_TAIL
            msgs = [{"role": "system", "content": VERIF_SYS}, {"role": "user", "content": user}]
        try:
            return tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True,
                                           enable_thinking=False)
        except TypeError:
            return tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)

    t0 = time.time(); n_pos = 0
    with open(out_path, "a", encoding="utf-8") as w:
        for i in range(0, len(todo), batch):
            chunk = todo[i:i + batch]
            prompts = [build_prompt(cls, code) for _, cls, code in chunk]
            enc = tok(prompts, return_tensors="pt", padding=True, truncation=True,
                      max_length=max_len).to(model.device)
            with torch.no_grad():
                gen = model.generate(**enc, max_new_tokens=max_new, do_sample=False,
                                     pad_token_id=tok.pad_token_id)
            outs = tok.batch_decode(gen[:, enc["input_ids"].shape[1]:], skip_special_tokens=True)
            for (key, cls, _), out in zip(chunk, outs):
                vuln = parse_vuln(out)
                w.write(json.dumps({"key": key, "cls": cls, "vuln": bool(vuln),
                                    "parsed": vuln is not None}, ensure_ascii=False) + "\n")
                n_pos += int(bool(vuln))
            w.flush()
            n = i + len(chunk)
            rate = n / max(1e-6, time.time() - t0)
            print(f"[{stage}] {n}/{len(todo)} pos={n_pos} {rate:.2f}/s "
                  f"ETA {int((len(todo)-n)/max(rate,1e-6))}s", file=sys.stderr, flush=True)
    print(f"[{stage}] ГОТОВО pos={n_pos}/{len(todo)}", file=sys.stderr, flush=True)


def assemble(verifier_out, out_pred):
    by_key = {}
    for line in open(verifier_out, encoding="utf-8"):
        line = line.strip()
        if not line:
            continue
        r = json.loads(line)
        if r.get("vuln"):
            by_key.setdefault(r["key"], []).append(r["cls"])
    with open(out_pred, "w", encoding="utf-8") as w:
        for key, classes in by_key.items():
            w.write(json.dumps({"key": key, "classes": sorted(set(classes))}, ensure_ascii=False) + "\n")
    print(f"[assemble] {len(by_key)} сниппетов с выжившими классами → {out_pred}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", required=True, choices=["strateg", "verifier", "assemble"])
    ap.add_argument("--pred", help="gate pred-file (для strateg)")
    ap.add_argument("--heldout", help="held-out bench (для strateg/verifier)")
    ap.add_argument("--in", dest="inp", help="вход стадии (strateg out для verifier; verifier out для assemble)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--batch", type=int, default=8)
    ap.add_argument("--max-len", type=int, default=4096)
    ap.add_argument("--max-new", type=int, default=24)
    ap.add_argument("--strateg-adapter", default="", help="переопределить Стратег-адаптер (напр. "
                    "data/models/strateg-32b-adapter-v2gpt для декоррелир. GPT-судьи)")
    args = ap.parse_args()
    if args.strateg_adapter:
        global STRATEG_ADAPTER
        STRATEG_ADAPTER = args.strateg_adapter
        print(f"[phase2] Стратег-адаптер override: {STRATEG_ADAPTER}", flush=True)

    if args.stage == "assemble":
        assemble(args.inp, args.out); return

    code_map = load_code_map(args.heldout)
    if args.stage == "strateg":
        pairs = build_pairs_from_pred(args.pred, code_map)
    else:
        pairs = build_pairs_from_survivors(args.inp, code_map)
    run_stage(args.stage, pairs, Path(args.out), args.batch, args.max_len, args.max_new)


if __name__ == "__main__":
    main()
