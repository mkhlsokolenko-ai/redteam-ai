#!/usr/bin/env python3
"""
Red Team AI — ДИСТИЛЛЯЦИЯ Стадия 2: Верификатор-8B перепроверяет позитивы Стратега.

Вход = позитивы Стадии 1 (candidates_labeled.jsonl, vuln==true). Второй НЕЗАВИСИМЫЙ
судья (Qwen3-8B + verifier-8b-adapter, ДРУГАЯ база, чем 32B-Стратег) голосует по
тому же файлу+классу. Согласие двух разных баз = anti-collapse: отсекает class-drift
Стратега (когда 32B уверенно, но неверно относит файл к классу). В дистиллир. корпус
(Стадия 3) идут ТОЛЬКО файлы, где ОБА судьи сказали vuln=true (agree=true).

ПАРИТЕТ С ПРОДОМ: SYSTEM/TAIL/сборка user/parse_vuln/max_length взяты байт-в-байт из
serve_verifier.py (боевой эндпоинт). Верификатор наружу видит ровно этот формат.

Batch-инференс (transformers, left-pad, greedy). Crash-safe: resume по sha.

Запуск НА БОКСЕ:
  .venv-train/bin/python tools/distill/verify_labels.py \
     --labeled data/distill/candidates_labeled.jsonl \
     --out data/distill/candidates_verified.jsonl --batch 8
"""
from __future__ import annotations
import argparse, json, re, sys, time
from pathlib import Path

import torch
from transformers import AutoTokenizer, AutoModelForCausalLM, BitsAndBytesConfig
from peft import PeftModel

BASE = "Qwen/Qwen3-8B"
ADAPTER = "data/models/verifier-8b-adapter"

# ПАРИТЕТ с serve_verifier.py (боевой верификатор) — байт-в-байт.
SYSTEM = (
    "Ты — верификатор уязвимостей. Тебе дают код (иногда со звеньями потока данных и "
    "окружением). Определи, есть ли РЕАЛЬНАЯ уязвимость указанного типа, учитывая контекст "
    "(cross-file защиты, auth, noindex, шифрование, проверку владельца, egress данных). "
    "ФОРМАТ ОТВЕТА: ровно ОДИН валидный JSON-объект и НИЧЕГО больше. Начни с символа '{', "
    "поле \"vuln\" (true|false) ПЕРВЫМ, затем \"reason\" (максимум 100 символов). "
    "Без markdown, без ```, без текста вне JSON. Пример: {\"vuln\": true, \"reason\": \"...\"}")
TAIL = ("\n\n=== ЗАДАЧА ===\nНа основе кода выше ответь РОВНО одним JSON-объектом "
        "и ничем больше: {\"vuln\": true|false, \"reason\": \"<кратко>\"}")


def parse_vuln(out):
    for rx in (r'"vuln"\s*:\s*(true|false)', r'\bvuln\b["\']?\s*[:=]\s*(true|false)', r'\b(true|false)\b'):
        m = re.search(rx, out, re.I)
        if m:
            return m.group(1).lower() == "true"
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
    ap.add_argument("--labeled", required=True, help="выход Стадии 1 (candidates_labeled.jsonl)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--batch", type=int, default=8)
    ap.add_argument("--max-new", type=int, default=128)
    ap.add_argument("--max-len", type=int, default=3072, help="контекст верификатора (как в train/serve)")
    args = ap.parse_args()

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    done = load_done(out_path)
    print(f"[verify] уже проверено: {len(done)}", file=sys.stderr, flush=True)

    # берём ТОЛЬКО позитивы Стратега (vuln==true) — Стадия 2 перепроверяет позитивы.
    cands, seen_pos = [], 0
    with open(args.labeled, encoding="utf-8") as f:
        for line in f:
            try:
                r = json.loads(line)
            except Exception:
                continue
            if not r.get("vuln"):
                continue
            seen_pos += 1
            if r.get("sha") and r["sha"] not in done:
                cands.append(r)
    print(f"[verify] позитивов Стратега всего: {seen_pos}; к проверке: {len(cands)}",
          file=sys.stderr, flush=True)
    if not cands:
        return

    print("[verify] грузим Qwen3-8B + verifier-адаптер (4-bit)…", file=sys.stderr, flush=True)
    tok = AutoTokenizer.from_pretrained(BASE)
    tok.padding_side = "left"
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    bnb = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",
                             bnb_4bit_compute_dtype=torch.bfloat16, bnb_4bit_use_double_quant=True)
    model = AutoModelForCausalLM.from_pretrained(BASE, quantization_config=bnb, device_map="auto",
                                                 attn_implementation="sdpa")
    model = PeftModel.from_pretrained(model, ADAPTER)
    model.eval()
    print("[verify] модель готова", file=sys.stderr, flush=True)

    def build_prompt(r):
        # СБОРКА USER — как в serve_verifier.verify(): префикс класса + код[:8000] + TAIL.
        user = f"// класс-кандидат: {r['weak_class']}\n" + (r.get("code") or "")[:8000] + TAIL
        msgs = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user}]
        return tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)

    t0 = time.time()
    n_agree = 0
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
                pred = parse_vuln(out)
                ver = pred is True
                agree = ver  # Стратег уже true (фильтр входа) → agree == вердикт верификатора
                rsn = ""
                mr = re.search(r'"reason"\s*:\s*"([^"]*)"', out)
                if mr:
                    rsn = mr.group(1)
                rec = {"sha": r["sha"], "file_path": r["file_path"], "weak_class": r["weak_class"],
                       "repo": r.get("repo", ""), "language": r.get("language", ""),
                       "code": r["code"], "strateg_vuln": True,
                       "verifier_vuln": ver, "verifier_reason": rsn,
                       "verifier_parsed": pred is not None, "agree": agree}
                w.write(json.dumps(rec, ensure_ascii=False) + "\n")
                n_agree += int(agree)
            w.flush()
            n = i + len(batch)
            rate = n / max(1e-6, time.time() - t0)
            print(f"[verify] {n}/{len(cands)}  agree={n_agree}  {rate:.2f}/s  "
                  f"ETA {int((len(cands)-n)/max(rate,1e-6))}s", file=sys.stderr, flush=True)

    print(f"[verify] ГОТОВО. Согласие двух судей (distilled+): {n_agree}/{len(cands)}",
          file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
