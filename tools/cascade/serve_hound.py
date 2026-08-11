#!/usr/bin/env python3
"""
🐕 ГОНЧАЯ-3B — эндпоинт recall-гейта (surface-детектор) на L4.

Boевая Гончая v3: Qwen2.5-Coder-3B-Instruct + surface-адаптер. По фрагменту кода
предсказывает набор классов уязвимой ПОВЕРХНОСТИ (не обязательно эксплуатируемых —
это решают Стратег+Верификатор дальше). Пустой список = НЕ пропускать к Стратегу.

Роль в единой цепочке: 🐕 Гончая-3B (L4) -> 🔭 Контекст -> 🧠 Стратег-32B (clare)
-> ⚔️ Верификатор-8B (clare). 3B ловит EVASIVE-поверхность, которую регекс пропускает
(Плечо C: evasive-recall Гончей 1.00 против 0.50 у регекса).

Запуск на L4 (23GB, bf16 хватает — модель ~6GB):
  ~/rt/bin/python serve_hound.py --port 8902
Health: GET /health -> "ok". Скоринг: POST /surface {"code": "..."} -> {"classes":[...]}
"""
import argparse, json, os, re, torch
from flask import Flask, request, jsonify
from transformers import AutoTokenizer, AutoModelForCausalLM
from peft import PeftModel

BASE = os.environ.get("HOUND_BASE", "Qwen/Qwen2.5-Coder-3B-Instruct")
ADAPTER = os.environ.get("HOUND_ADAPTER", "/root/hound-surface-adapter")
SYSTEM = ("Ты — детектор ПОВЕРХНОСТИ уязвимостей в vibe-coded коде. По фрагменту определи, "
          "какие классы уязвимой поверхности в нём присутствуют (не обязательно эксплуатируемые "
          "— это решит другой агент). Ответ строго JSON: {\"classes\": [<список class_id или пусто>]}.")

app = Flask(__name__)
_tok = None
_model = None


def load():
    global _tok, _model
    _tok = AutoTokenizer.from_pretrained(BASE)
    if _tok.pad_token is None:
        _tok.pad_token = _tok.eos_token
    m = AutoModelForCausalLM.from_pretrained(BASE, dtype=torch.bfloat16,
                                             device_map="auto", attn_implementation="sdpa")
    _model = PeftModel.from_pretrained(m, ADAPTER)
    _model.eval()
    print(">>> Гончая-3B загружена (surface-адаптер)", flush=True)


@app.get("/health")
def health():
    return "ok"


def _parse_cls(gen):
    m = re.search(r"\{.*\}", gen, re.S)
    if m:
        try:
            return list(json.loads(m.group(0)).get("classes", []))
        except Exception:
            pass
    return []


def _build(code):
    msgs = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": (code or "")[:4000]}]
    return _tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)


def _gen_batch(prompts):
    if _tok.padding_side != "left":
        _tok.padding_side = "left"
    ids = _tok(prompts, return_tensors="pt", truncation=True, max_length=1024, padding=True).to(_model.device)
    with torch.no_grad():
        g = _model.generate(**ids, max_new_tokens=96, do_sample=False, pad_token_id=_tok.pad_token_id)
    plen = ids.input_ids.shape[1]
    return [_tok.decode(g[i][plen:], skip_special_tokens=True) for i in range(len(prompts))]


@app.post("/surface")
def surface():
    code = (request.get_json(force=True).get("code") or "")[:4000]
    gen = _gen_batch([_build(code)])[0]
    return jsonify({"classes": _parse_cls(gen), "raw": gen[:400]})


@app.post("/surface_batch")
def surface_batch():
    items = (request.get_json(force=True) or {}).get("items", [])
    if not items:
        return jsonify({"results": []})
    BATCH = max(1, int(os.environ.get("HOUND_BATCH", "8")))
    prompts = [_build(it.get("code", "")) for it in items]
    gens = []
    for i in range(0, len(prompts), BATCH):
        gens.extend(_gen_batch(prompts[i:i + BATCH]))
    return jsonify({"results": [{"classes": _parse_cls(g)} for g in gens]})


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8902)
    a = ap.parse_args()
    load()
    app.run(host="127.0.0.1", port=a.port, threaded=False)
