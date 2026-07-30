#!/usr/bin/env python3
"""
Red Team AI — ДИСТИЛЛЯЦИЯ: Стратег-32B размечает recall-gap кандидатов (НА БОКСЕ).

Учитель = наш дообученный Стратег (Qwen3-32B + strateg-32b-adapter). Для каждого
кандидата (weak_class=X от слабого претрайажа) спрашиваем боевым промптом Стратега
«реально ли это уязвимость класса X?». vuln=true → surface-метка X подтверждена
учителем. Это ровно боевая компетенция Стратега (паритет с /judge).

ПАРИТЕТ ПРОМПТА с build_strateg_corpus / serve_strateg_deepseek (SYS ниже).
Qwen3 reasoning ОТКЛЮЧЁН (enable_thinking=False) — нужен прямой JSON, не CoT.

Batch-инференс (transformers, left-pad, greedy). Crash-safe: resume по уже
обработанным sha (дописывает .partial построчно, атомарный флаш).

Запуск НА БОКСЕ:
  .venv-train/bin/python tools/distill/strateg_label.py \
     --candidates data/distill/candidates_distill.jsonl \
     --out data/distill/candidates_labeled.jsonl --batch 8
"""
from __future__ import annotations
import argparse, json, re, sys, time
from pathlib import Path

import torch
from transformers import AutoTokenizer, AutoModelForCausalLM
from peft import PeftModel

BASE = "Qwen/Qwen3-32B"
ADAPTER = "data/models/strateg-32b-adapter"

# ПАРИТЕТ с serve_strateg_deepseek.SYS (класс подставляется).
SYS = (
    "Ты — Стратег AppSec (второй независимый судья каскада). Тебе дают bundle: целевой файл + "
    "звенья потока данных + окружение (собрано статически). Класс-кандидат: {cls}. Реально ли "
    "это уязвимость данного класса? Учитывай окружение и поток (cross-file защиты, auth, noindex, "
    "шифрование, проверку владельца, egress данных). Если уязвимость РЕАЛЬНА — построй короткую "
    "attack_chain (2-5 шагов эксплуатации: точка входа -> поток -> сток -> воздействие).\n"
    "Ответ строго ОДИН JSON-объект и ничего больше: {{\"vuln\": true|false, \"severity\": "
    "\"critical|high|medium|low\", \"reason\": \"<кратко со ссылкой на код>\", "
    "\"attack_chain\": [\"шаг1\", \"шаг2\", ...]}}. Если vuln=false — attack_chain: []."
)

# VERDICT-ONLY: только метка для дистилляции. attack_chain строится на лету в проде.
# Тот же класс-специфичный вопрос, но выход = один короткий JSON → декод в ~15-20x короче.
SYS_VERDICT = (
    "Ты — Стратег AppSec (второй независимый судья каскада). Дают целевой файл + окружение. "
    "Класс-кандидат: {cls}. Реально ли это уязвимость ИМЕННО данного класса? Учитывай окружение "
    "и поток (cross-file защиты, auth, noindex, шифрование, проверку владельца, egress). "
    "Ответь строго ОДНИМ JSON и ничего больше: {{\"vuln\": true}} или {{\"vuln\": false}}."
)


def extract_json(txt: str):
    t = re.sub(r"^```(?:json)?\s*|\s*```$", "", txt.strip(), flags=re.I | re.M).strip()
    # снять reasoning-хвост если просочился
    t = re.sub(r"<think>.*?</think>", "", t, flags=re.S).strip()
    m = re.search(r"\{.*\}", t, re.S)
    if not m:
        return None
    try:
        return json.loads(m.group(0))
    except Exception:
        return None


def load_done(out_path: Path):
    done = set()
    if out_path.exists():
        with open(out_path, encoding="utf-8") as f:
            for line in f:
                try:
                    done.add(json.loads(line)["sha"])
                except Exception:
                    continue
    return done


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--candidates", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--batch", type=int, default=8)
    ap.add_argument("--max-new", type=int, default=320)
    ap.add_argument("--max-len", type=int, default=6144, help="макс. вход в токенах")
    ap.add_argument("--verdict-only", action="store_true",
                    help="только {vuln:true|false} (короткий декод, дистилляция меток)")
    args = ap.parse_args()

    sys_tmpl = SYS_VERDICT if args.verdict_only else SYS

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    done = load_done(out_path)
    print(f"[label] уже размечено: {len(done)}", file=sys.stderr, flush=True)

    cands = []
    with open(args.candidates, encoding="utf-8") as f:
        for line in f:
            try:
                r = json.loads(line)
            except Exception:
                continue
            if r.get("sha") and r["sha"] not in done:
                cands.append(r)
    print(f"[label] к разметке: {len(cands)}", file=sys.stderr, flush=True)
    if not cands:
        return

    print("[label] грузим Qwen3-32B + strateg-адаптер…", file=sys.stderr, flush=True)
    tok = AutoTokenizer.from_pretrained(BASE)
    tok.padding_side = "left"
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    model = AutoModelForCausalLM.from_pretrained(BASE, torch_dtype=torch.bfloat16, device_map="auto")
    model = PeftModel.from_pretrained(model, ADAPTER)
    model.eval()
    print("[label] модель готова", file=sys.stderr, flush=True)

    def build_prompt(r):
        msgs = [{"role": "system", "content": sys_tmpl.format(cls=r["weak_class"])},
                {"role": "user", "content": (r.get("code") or "")[:12000]}]
        # enable_thinking=False → прямой JSON без CoT (Qwen3)
        try:
            return tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True,
                                           enable_thinking=False)
        except TypeError:
            return tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)

    t0 = time.time()
    n_pos = 0
    with open(out_path, "a", encoding="utf-8") as w:
        for i in range(0, len(cands), args.batch):
            batch = cands[i:i + args.batch]
            prompts = [build_prompt(r) for r in batch]
            enc = tok(prompts, return_tensors="pt", padding=True, truncation=True,
                      max_length=args.max_len).to(model.device)
            with torch.no_grad():
                gen = model.generate(**enc, max_new_tokens=args.max_new, do_sample=False,
                                     pad_token_id=tok.pad_token_id)
            outs = tok.batch_decode(gen[:, enc["input_ids"].shape[1]:], skip_special_tokens=True)
            for r, out in zip(batch, outs):
                v = extract_json(out)
                vuln = bool(v.get("vuln")) if isinstance(v, dict) else False
                rec = {"sha": r["sha"], "file_path": r["file_path"], "weak_class": r["weak_class"],
                       "repo": r.get("repo", ""), "language": r.get("language", ""),
                       "code": r["code"], "vuln": vuln,
                       "severity": (v or {}).get("severity", ""), "reason": (v or {}).get("reason", ""),
                       "parsed": v is not None}
                w.write(json.dumps(rec, ensure_ascii=False) + "\n")
                n_pos += int(vuln)
            w.flush()
            n = i + len(batch)
            rate = n / max(1e-6, time.time() - t0)
            print(f"[label] {n}/{len(cands)}  pos={n_pos}  {rate:.2f}/s  "
                  f"ETA {int((len(cands)-n)/max(rate,1e-6))}s", file=sys.stderr, flush=True)

    print(f"[label] ГОТОВО. Положительных (vuln=true): {n_pos}/{len(cands)}", file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
