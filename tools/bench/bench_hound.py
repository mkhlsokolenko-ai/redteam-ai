#!/usr/bin/env python3
"""
Red Team AI — бенч-харнесс Гончей (surface-детектор): фиксированный набор, P/R/F1
на класс, exact-match, macro-F1 по группам (AI-native ↔ классический appsec).
Одно мерило для СРАВНЕНИЯ версий: baseline (до тонких классов) ↔ v3.1 (после скрапа).

Режимы:
  # прогнать модель по фикс-набору → результат в JSON (тег версии)
  python tools/bench/bench_hound.py --adapter data/models/hound-surface-adapter-v3 \
      --eval data/training/surface_val.jsonl --tag v3-baseline --out data/bench/v3-baseline.json

  # сравнить два прогона (before → after), акцент на тонких классах
  python tools/bench/bench_hound.py --compare data/bench/v3-baseline.json data/bench/v3.1.json

Инференс требует GPU → гоняем на боксе (venv .venv-train). Compare — где угодно (только JSON).
База: Qwen/Qwen2.5-Coder-3B-Instruct + LoRA-адаптер (peft).
"""
from __future__ import annotations
import argparse, collections, json, re, sys
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

MODEL = "Qwen/Qwen2.5-Coder-3B-Instruct"
THIN = {"c3_cloud_misconfig", "b8_sandbox_escape", "d4_insecure_output"}
GROUPS = {
    "ai_native": {"b5_prompt_injection", "b7_agent_tools", "d3_rag_ingest",
                  "c1_embed_egress", "c2_vector_egress", "d4_insecure_output",
                  "d5_sysprompt_leak", "b8_sandbox_escape"},
    "classic_appsec": {"a3_sqli", "a5_cmdi", "b2_idor", "d2_ssrf",
                       "b2c_route_no_auth", "c3_cloud_misconfig"},
}

# Бенч ест ОБА формата: обучающий {messages, meta.classes} И held-out {code, classes}.
# Для held-out строим тот же surface-промпт (снифаем system из surface_train, фолбэк — константа) —
# иначе KeyError 'messages' валит бенч на любом адаптере → argus_cycle пишет bench_failed.
_SURFACE_SYS_FALLBACK = ('Ты — детектор ПОВЕРХНОСТИ уязвимостей в vibe-coded коде. По фрагменту определи, '
                         'какие классы уязвимой поверхности в нём присутствуют (не обязательно эксплуатируемые '
                         '— это решит другой агент). Ответ строго JSON: {"classes": [<список class_id или пусто>]}.')


def _get_surface_sys() -> str:
    here = Path(__file__).resolve().parents[2]
    for p in (here / "data/training/surface_train.jsonl", Path("data/training/surface_train.jsonl")):
        try:
            with open(p, encoding="utf-8") as f:
                m = json.loads(f.readline()).get("messages") or []
            if m and m[0].get("role") == "system":
                return m[0]["content"]
        except Exception:
            pass
    return _SURFACE_SYS_FALLBACK


def _prompt_truth(r: dict, sys_prompt: str):
    """Запись → (messages[:2] для промпта, множество truth-классов). Ест {messages} И {code, classes}."""
    if r.get("messages"):
        return r["messages"][:2], set(r.get("meta", {}).get("classes", []))
    return ([{"role": "system", "content": sys_prompt}, {"role": "user", "content": r.get("code", "")}],
            set(r.get("classes", [])))


def prf(tp: int, fp: int, fn: int) -> dict:
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * p * r / (p + r) if p + r else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "P": round(p, 3), "R": round(r, 3), "F1": round(f1, 3)}


def _parse_pred(gen: str) -> set:
    m = re.search(r"\{.*\}", gen, re.S)
    if m:
        try:
            return set(json.loads(m.group(0)).get("classes", []))
        except Exception:
            pass
    return set()


def run_eval(adapter: str, eval_path: str, tag: str, max_new: int = 96, batch: int = 16) -> dict:
    import torch, re as _re  # noqa: F401  (re нужен внутри _parse_pred, импорт для окружения генерации)
    from transformers import AutoTokenizer, AutoModelForCausalLM
    from peft import PeftModel

    va = [json.loads(l) for l in open(eval_path, encoding="utf-8") if l.strip()]
    # База — из adapter_config адаптера (иначе 7B-адаптер грузится на 3B-базу → size mismatch).
    # Фолбэк: env HOUND_BASE → константа MODEL. Так один бенч работает и для 3B, и для 7B.
    import os
    base_id = MODEL
    if adapter and adapter != "BASE":
        try:
            _cfg = json.load(open(f"{adapter}/adapter_config.json", encoding="utf-8"))
            base_id = _cfg.get("base_model_name_or_path") or os.environ.get("HOUND_BASE", MODEL)
        except Exception:
            base_id = os.environ.get("HOUND_BASE", MODEL)
    print(f"[bench] база: {base_id}", flush=True)
    tok = AutoTokenizer.from_pretrained(base_id)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    tok.padding_side = "left"   # left-pad обязателен для батч-генерации (срез хвоста единый по строкам)
    base = AutoModelForCausalLM.from_pretrained(
        base_id, dtype=torch.bfloat16, device_map="auto", attn_implementation="sdpa")
    model = PeftModel.from_pretrained(base, adapter) if adapter and adapter != "BASE" else base
    model.eval()
    print(f"[bench] tag={tag} adapter={adapter} eval={eval_path} n={len(va)} batch={batch}")

    tp = collections.Counter(); fp = collections.Counter(); fn = collections.Counter()
    exact = 0
    done = 0
    sys_prompt = _get_surface_sys()
    for s in range(0, len(va), batch):
        chunk = va[s:s + batch]
        pt = [_prompt_truth(r, sys_prompt) for r in chunk]           # (messages, truth) — оба формата
        prompts = [tok.apply_chat_template(m, tokenize=False,
                                           add_generation_prompt=True) for m, _ in pt]
        enc = tok(prompts, return_tensors="pt", padding=True, truncation=True,
                  max_length=1024).to(model.device)
        with torch.no_grad():
            out = model.generate(**enc, max_new_tokens=max_new, do_sample=False,
                                 pad_token_id=tok.pad_token_id)
        in_len = enc.input_ids.shape[1]                  # left-pad → одинаков для всех строк батча
        gens = tok.batch_decode(out[:, in_len:], skip_special_tokens=True)
        for (_m, truth), gen in zip(pt, gens):
            pred = _parse_pred(gen)
            if pred == truth:
                exact += 1
            for c in truth | pred:
                if c in truth and c in pred: tp[c] += 1
                elif c in pred:              fp[c] += 1
                else:                        fn[c] += 1
        done += len(chunk)
        if done % 100 < batch:
            print(f"  …{done}/{len(va)}", file=sys.stderr)

    classes = sorted(set(tp) | set(fp) | set(fn))
    per_class = {c: prf(tp[c], fp[c], fn[c]) for c in classes}
    macro = lambda cs: round(sum(per_class[c]["F1"] for c in cs if c in per_class) /
                             max(1, len([c for c in cs if c in per_class])), 3)
    res = {"tag": tag, "adapter": adapter, "eval": eval_path, "n": len(va),
           "exact_match": round(exact / max(1, len(va)), 3),
           "macro_F1_all": macro(classes),
           "macro_F1_ai_native": macro(GROUPS["ai_native"]),
           "macro_F1_classic": macro(GROUPS["classic_appsec"]),
           "thin_F1": {c: per_class.get(c, {}).get("F1", 0.0) for c in sorted(THIN)},
           "per_class": per_class}
    return res


def compare(a_path: str, b_path: str):
    A = json.load(open(a_path, encoding="utf-8"))
    B = json.load(open(b_path, encoding="utf-8"))
    print(f"\n=== СРАВНЕНИЕ  {A['tag']}  →  {B['tag']} ===")
    print(f"{'класс':24} {'F1 '+A['tag'][:10]:>14} {'F1 '+B['tag'][:10]:>14} {'ΔF1':>8}")
    classes = sorted(set(A["per_class"]) | set(B["per_class"]))
    for c in classes:
        fa = A["per_class"].get(c, {}).get("F1", 0.0)
        fb = B["per_class"].get(c, {}).get("F1", 0.0)
        flag = "  ← тонкий" if c in THIN else ""
        d = fb - fa
        arrow = "▲" if d > 0.001 else ("▼" if d < -0.001 else "=")
        print(f"{c:24} {fa:>14.3f} {fb:>14.3f} {arrow}{d:>+7.3f}{flag}")
    print("-" * 64)
    for k in ("exact_match", "macro_F1_all", "macro_F1_ai_native", "macro_F1_classic"):
        print(f"{k:24} {A.get(k,0):>14.3f} {B.get(k,0):>14.3f} {B.get(k,0)-A.get(k,0):>+8.3f}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--adapter", help="путь к LoRA-адаптеру (или BASE для голой модели)")
    ap.add_argument("--eval", default="data/training/surface_val.jsonl")
    ap.add_argument("--tag", default="run")
    ap.add_argument("--out", default="")
    ap.add_argument("--batch", type=int, default=16, help="размер батча инференса (1 = старый по-строчно)")
    ap.add_argument("--compare", nargs=2, metavar=("A.json", "B.json"),
                    help="сравнить два готовых результата (before → after)")
    args = ap.parse_args()

    if args.compare:
        compare(*args.compare)
        return
    if not args.adapter:
        ap.error("нужен --adapter (или --compare A B)")
    res = run_eval(args.adapter, args.eval, args.tag, batch=args.batch)
    out = args.out or f"data/bench/{args.tag}.json"
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    json.dump(res, open(out, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    print(f"\n=== {args.tag} ===")
    print(f"exact-match={res['exact_match']}  macroF1={res['macro_F1_all']} "
          f"(ai={res['macro_F1_ai_native']} classic={res['macro_F1_classic']})")
    print(f"тонкие F1: {res['thin_F1']}")
    print(f"→ {out}")


if __name__ == "__main__":
    main()
