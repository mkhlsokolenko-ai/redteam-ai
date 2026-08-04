#!/usr/bin/env python3
"""
Red Team AI — inference-эндпоинт дообученного верификатора Qwen-8B (на clare).

Грузит базу + наш адаптер ОДИН раз, держит тёплой. POST /verify {bundle, class} ->
{verdict: CONFIRMED|REFUTED|UNCERTAIN, reason}. Формат-фиксы как в train (TAIL,
max_length 3072, мягкий парсинг). Bind 127.0.0.1 -> приватно; каскад ходит через
SSH-туннель (verifier наружу не торчит).

Запуск (clare): ~/rt/bin/python serve_verifier.py --port 8900
Health: GET /health -> ok
"""
import argparse, json, os, re, torch
from flask import Flask, request, jsonify
from transformers import AutoTokenizer, AutoModelForCausalLM, BitsAndBytesConfig
from peft import PeftModel

MODEL = os.environ.get("VERIFIER_BASE", "Qwen/Qwen3-8B")
ADAPTER = os.environ.get("VERIFIER_ADAPTER", "/root/verifier-8b-adapter")
SYSTEM = (
    "Ты — верификатор уязвимостей. Тебе дают код (иногда со звеньями потока данных и "
    "окружением). Определи, есть ли РЕАЛЬНАЯ уязвимость указанного типа, учитывая контекст "
    "(cross-file защиты, auth, noindex, шифрование, проверку владельца, egress данных). "
    "ФОРМАТ ОТВЕТА: ровно ОДИН валидный JSON-объект и НИЧЕГО больше. Начни с символа '{', "
    "поле \"vuln\" (true|false) ПЕРВЫМ, затем \"reason\" (максимум 100 символов). "
    "Без markdown, без ```, без текста вне JSON. Пример: {\"vuln\": true, \"reason\": \"...\"}")
TAIL = ("\n\n=== ЗАДАЧА ===\nНа основе кода выше ответь РОВНО одним JSON-объектом "
        "и ничем больше: {\"vuln\": true|false, \"reason\": \"<кратко>\"}")

app = Flask(__name__)
_tok = None
_model = None


def parse_vuln(out):
    for rx in (r'"vuln"\s*:\s*(true|false)', r'\bvuln\b["\']?\s*[:=]\s*(true|false)', r'\b(true|false)\b'):
        m = re.search(rx, out, re.I)
        if m:
            return m.group(1).lower() == "true"
    return None


def load():
    global _tok, _model
    _tok = AutoTokenizer.from_pretrained(MODEL)
    if _tok.pad_token is None:
        _tok.pad_token = _tok.eos_token
    bnb = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",
                             bnb_4bit_compute_dtype=torch.bfloat16, bnb_4bit_use_double_quant=True)
    m = AutoModelForCausalLM.from_pretrained(MODEL, quantization_config=bnb, device_map="auto",
                                             attn_implementation="sdpa")
    _model = PeftModel.from_pretrained(m, ADAPTER)
    _model.eval()
    print("верификатор загружен (Qwen-8B + adapter)", flush=True)


@app.route("/health")
def health():
    return "ok"


@app.route("/verify", methods=["POST"])
def verify():
    d = request.get_json(force=True) or {}
    cls = d.get("class", "?")
    bundle = d.get("bundle", "")
    user = f"// класс-кандидат: {cls}\n" + bundle[:8000] + TAIL
    msgs = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user}]
    prompt = _tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)
    ids = _tok(prompt, return_tensors="pt", truncation=True, max_length=3072).to(_model.device)
    with torch.no_grad():
        g = _model.generate(**ids, max_new_tokens=128, do_sample=False, pad_token_id=_tok.pad_token_id)
    gen = _tok.decode(g[0][ids.input_ids.shape[1]:], skip_special_tokens=True)
    pred = parse_vuln(gen)
    verdict = "CONFIRMED" if pred is True else ("REFUTED" if pred is False else "UNCERTAIN")
    rsn = ""
    mr = re.search(r'"reason"\s*:\s*"([^"]*)"', gen)
    if mr:
        rsn = mr.group(1)
    return jsonify({"verdict": verdict, "reason": rsn})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8900)
    args = ap.parse_args()
    load()
    app.run(host="127.0.0.1", port=args.port)


if __name__ == "__main__":
    main()
