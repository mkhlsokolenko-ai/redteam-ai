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


@app.post("/surface")
def surface():
    data = request.get_json(force=True)
    code = (data.get("code") or "")[:4000]
    msgs = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": code}]
    prompt = _tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)
    ids = _tok(prompt, return_tensors="pt", truncation=True, max_length=1024).to(_model.device)
    with torch.no_grad():
        g = _model.generate(**ids, max_new_tokens=96, do_sample=False, pad_token_id=_tok.pad_token_id)
    gen = _tok.decode(g[0][ids.input_ids.shape[1]:], skip_special_tokens=True)
    cls = []
    m = re.search(r"\{.*\}", gen, re.S)
    if m:
        try:
            cls = json.loads(m.group(0)).get("classes", [])
        except Exception:
            pass
    return jsonify({"classes": cls, "raw": gen[:400]})


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8902)
    a = ap.parse_args()
    load()
    app.run(host="127.0.0.1", port=a.port, threaded=False)
