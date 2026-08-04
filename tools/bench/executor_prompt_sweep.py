#!/usr/bin/env python3
"""
Red Team AI — SWEEP промпт-строгости Экзекьютера (подбор гиперпараметров).

Задача: найти вариант, где held-out RECALL снижен до ПРИЕМЛЕМОГО (уходим от флуда loose
R~0.98, но не в коллапс hardened R~0.17) при хорошем precision. Синтетик наказывает
real-калибровку → тут меряем чистую строгость на СБАЛАНСИРОВАННОМ мини-бенче (N/класс).

Грузит Mistral ОДИН раз → гоняет 10 вариантов строгости по одному набору → таблица P/R/F1.
Вариант = общий stem + РЕШАЮЩЕЕ ПРАВИЛО (градиент от loosest V1 к strictest V10).

Запуск: py tools/bench/executor_prompt_sweep.py --base <M> --bits 4 --per-class 6
Выход:  data/bench/prompt_sweep.json + таблица в stdout
"""
import argparse, json, os, re, sys, collections, warnings
warnings.filterwarnings("ignore")
import torch
from transformers import AutoTokenizer, AutoModelForCausalLM

STEM = ("Ты — Экзекьютер: red-team эксплойт-инженер. Дают код + класс-кандидат {cls}. ПОСТРОЙ "
        "конкретную атаку: определи (1) точку недоверенного внешнего ввода; (2) путь ввод→опасный "
        "sink; (3) отсутствующие guard'ы (auth/tenant/sanitizer/ownership). ")
TAIL = " Ответь РОВНО одним JSON: {{\"exploitable\": true|false}}."

# 10 вариантов: РЕШАЮЩЕЕ ПРАВИЛО, градиент строгости V1(loose)→V10(strict)
RULES = {
    "V1_loose":      "ЭКСПЛУАТИРУЕМО, если есть путь ввод→sink без guard'а (ввод считай потенциально внешним).",
    "V2_loose_demo": "ЭКСПЛУАТИРУЕМО при пути ввод→sink без guard. false ТОЛЬКО если ЯВНО демо/tutorial или данные строго локальные.",
    "V3_bal_minus":  "ЭКСПЛУАТИРУЕМО, если строится атака. false, если guard есть ИЛИ данные локальные ИЛИ демо.",
    "V4_balanced":   "ЭКСПЛУАТИРУЕМО при всех трёх. false, если ввод не пользовательский ИЛИ данные самоконтролируемые/локальные ИЛИ guard ИЛИ демо ИЛИ dev-настройка.",
    "V5_bal_lib":    "ЭКСПЛУАТИРУЕМО при всех трёх. false, если ввод не пользовательский ИЛИ локальные данные ИЛИ guard ИЛИ демо ИЛИ dev-настройка ИЛИ библиотечный код без точки входа.",
    "V6_input_clear":"ЭКСПЛУАТИРУЕМО ТОЛЬКО если ввод ЯВНО пользовательский/внешний, есть путь до sink и НЕТ guard. Иначе false.",
    "V7_input_rej":  "ЭКСПЛУАТИРУЕМО ТОЛЬКО если ввод ЯВНО внешний + путь до sink + нет guard. false при демо/dev/библиотечном коде/локальных данных.",
    "V8_proof":      "Требуй ДОКАЗАТЕЛЬСТВА: ясная точка внешнего ввода + полный путь до sink + подтверждённое отсутствие guard. Сомнение → false.",
    "V9_proof_dep":  "Требуй доказательства (внешний ввод + путь + нет guard) И контекст развёрнутого приложения. Сомнение → false.",
    "V10_strict":    "ВСЕ ЧЕТЫРЕ обязательны: внешний ввод + путь до sink + нет guard + развёрнутый многопользовательский продукт. Любое сомнение или demo/local/dev/library → false.",
}


def parse_expl(out):
    t = re.sub(r"<[^>]*think[^>]*>.*?</[^>]*think[^>]*>", "", out, flags=re.S | re.I)
    t = re.sub(r"<[^>]*think[^>]*>.*$", "", t, flags=re.S | re.I)
    ms = re.findall(r'"exploitable"\s*:\s*(true|false)', t, re.I) or re.findall(r'\b(true|false)\b', t, re.I)
    return (ms[-1].lower() == "true") if ms else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="unsloth/Mistral-Small-24B-Instruct-2501")
    ap.add_argument("--test", default="data/bench/heldout_ALL.bench.jsonl")
    ap.add_argument("--per-class", type=int, default=6, help="сниппетов на класс в мини-бенч")
    ap.add_argument("--bits", type=int, default=4, choices=[4, 8, 16])
    ap.add_argument("--batch", type=int, default=8)
    ap.add_argument("--out", default="data/bench/prompt_sweep.json")
    a = ap.parse_args()

    # 1) сбалансированный мини-бенч: первые N по каждому weak_class (детерминированно)
    rows = [json.loads(l) for l in open(a.test, encoding="utf-8") if l.strip()]
    by = collections.defaultdict(list)
    for r in rows:
        by[r["weak_class"]].append(r)
    mini = []
    for c in sorted(by):
        mini.extend(sorted(by[c], key=lambda r: r.get("code", ""))[:a.per_class])
    print(f"[sweep] мини-бенч {len(mini)} сниппетов ({len(by)} классов × ~{a.per_class})", file=sys.stderr)

    # 2) грузим Mistral ОДИН раз
    tok = AutoTokenizer.from_pretrained(a.base, trust_remote_code=True)
    tok.padding_side = "left"
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    kw = dict(torch_dtype=torch.bfloat16, device_map="auto", trust_remote_code=True)
    if a.bits in (4, 8):
        from transformers import BitsAndBytesConfig
        kw["quantization_config"] = (BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",
                                     bnb_4bit_compute_dtype=torch.bfloat16, bnb_4bit_use_double_quant=True)
                                     if a.bits == 4 else BitsAndBytesConfig(load_in_8bit=True))
    try:
        model = AutoModelForCausalLM.from_pretrained(a.base, attn_implementation="sdpa", **kw)
    except Exception:
        model = AutoModelForCausalLM.from_pretrained(a.base, **kw)
    model.eval()

    def judge_batch(items, rule):
        outs = []
        for i in range(0, len(items), a.batch):
            chunk = items[i:i + a.batch]
            prompts = []
            for r in chunk:
                sysmsg = STEM.format(cls=r["weak_class"]) + rule + TAIL
                msgs = [{"role": "system", "content": sysmsg}, {"role": "user", "content": (r.get("code") or "")[:9000]}]
                try:
                    prompts.append(tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True))
                except Exception:
                    prompts.append(sysmsg + "\n\n" + (r.get("code") or "")[:9000])
            enc = tok(prompts, return_tensors="pt", padding=True, truncation=True, max_length=4096).to(model.device)
            with torch.no_grad():
                gen = model.generate(**enc, max_new_tokens=48, do_sample=False, pad_token_id=tok.pad_token_id)
            outs += tok.batch_decode(gen[:, enc["input_ids"].shape[1]:], skip_special_tokens=True)
        return outs

    # 3) прогон всех вариантов
    results = {}
    for name, rule in RULES.items():
        outs = judge_batch(mini, rule)
        tp = fp = fn = tn = err = 0
        for r, o in zip(mini, outs):
            gold = r["weak_class"] in r.get("classes", [])
            e = parse_expl(o)
            if e is None:
                err += 1; continue
            if gold and e: tp += 1
            elif gold and not e: fn += 1
            elif not gold and e: fp += 1
            else: tn += 1
        P = tp / (tp + fp) if tp + fp else 0.0
        R = tp / (tp + fn) if tp + fn else 0.0
        F = 2 * P * R / (P + R) if P + R else 0.0
        results[name] = {"P": round(P, 3), "R": round(R, 3), "F1": round(F, 3),
                         "tp": tp, "fp": fp, "fn": fn, "tn": tn, "err": err}
        print(f"[sweep] {name:16} P={P:.2f} R={R:.2f} F1={F:.3f} (tp{tp}/fp{fp}/fn{fn}/tn{tn})", file=sys.stderr, flush=True)

    print("\n=== SWEEP РЕЗУЛЬТАТ (строгость V1-loose → V10-strict) ===")
    print(f"{'variant':17}{'P':>6}{'R':>6}{'F1':>7}   fp(флуд)")
    for name in RULES:
        v = results[name]
        print(f"{name:17}{v['P']:>6.2f}{v['R']:>6.2f}{v['F1']:>7.3f}   {v['fp']}")
    json.dump({"base": a.base, "n": len(mini), "per_class": a.per_class, "results": results},
              open(a.out, "w"), ensure_ascii=False, indent=1)
    print(f"\n→ {a.out}")


if __name__ == "__main__":
    main()
