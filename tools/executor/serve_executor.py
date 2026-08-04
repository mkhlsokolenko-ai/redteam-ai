#!/usr/bin/env python3
"""
Red Team AI — ⚔️ ЭКЗЕКЬЮТЕР: inference-эндпоинт финальной стадии каскада.

Рамка exploit-construction («ПОСТРОЙ атаку», не «уязвимо ли?») — она пробила потолок
precision (binary-судья ~0.59 → Экзекьютер 0.81 на той же модели). Локальный, без egress.
Судья параметризован: Mistral-Small-24B (dense, декоррелир. от Qwen+Gemma) по умолчанию,
Seed-OSS-36B / любой dense-reasoner через EXECUTOR_MODEL. Опц. bnb-4bit для крупных.

Грузит модель ОДИН раз, держит тёплой. POST /executor {code, class} ->
{exploitable: bool, chain: str}. Bind 127.0.0.1 -> приватно (каскад ходит локально/через туннель).

ENV:
  EXECUTOR_MODEL   базовая модель судьи (deff. mistralai зеркало ниже)
  EXECUTOR_BITS    4|8|16 (deff. 4 — bnb-nf4, влезает крупный на одну карту)
  EXECUTOR_MAXNEW  токен-бюджет вердикта (deff. 512 — thinking-модели думают перед JSON)
Запуск:  EXECUTOR_MODEL=... ~/rt/bin/python serve_executor.py --port 8904
Health:  GET /health -> ok
"""
import argparse, os, re, torch
from flask import Flask, request, jsonify
from transformers import AutoTokenizer, AutoModelForCausalLM

MODEL = os.environ.get("EXECUTOR_MODEL", "unsloth/Mistral-Small-24B-Instruct-2501")
BITS = int(os.environ.get("EXECUTOR_BITS", "4"))
MAXNEW = int(os.environ.get("EXECUTOR_MAXNEW", "512"))

# Тот же hardened SYS_EXEC, что в бенче (tools/bench/executor_rr_local.py) — держать синхронно.
SYS_EXEC = (
    "Ты — Экзекьютер: red-team эксплойт-инженер. Дают код + класс-кандидат. ПОСТРОЙ конкретную РАБОЧУЮ "
    "атаку, НЕ оценивай абстрактно. Нужны ВСЕ четыре условия: (1) точка НЕДОВЕРЕННОГО ВНЕШНЕГО ввода "
    "(запрос пользователя / загруженный им файл / сторонний контент) — НЕ разработчик и НЕ локальные/"
    "хардкод-данные; (2) путь ввод→опасный sink; (3) на этом пути ОТСУТСТВУЕТ guard (auth/tenant/"
    "sanitizer/ownership); (4) код исполняется в РАЗВЁРНУТОМ многопользовательском продукте. "
    "ЭКСПЛУАТИРУЕМО только если строится рабочая атака при ВСЕХ четырёх. Верни false, если ЛЮБОЕ из: "
    "ввод не пользовательский ИЛИ данные самоконтролируемые/локальные (напр. from_documents по локальным "
    "файлам, хардкод-корпус, свой индекс); guard присутствует; это ДЕМО/ПРИМЕР/tutorial/notebook/sample/"
    "cookbook/recipe (иллюстративный скрипт, не продукт); dev/debug-настройка (dev_prompt, debug-флаг); "
    "чисто библиотечный внутренний код без точки входа. Лучше пропустить сомнительное (false), чем "
    "раздуть флуд. Ответь РОВНО одним JSON: {{\"exploitable\": true|false, \"chain\": \"<кратко>\"}}. Класс: {cls}.")

app = Flask(__name__)
_tok = None
_model = None


def parse_expl(out):
    # снять reasoning-блоки любых thinking-моделей (<think>, <seed:think>, ...)
    t = re.sub(r"<[^>]*think[^>]*>.*?</[^>]*think[^>]*>", "", out, flags=re.S | re.I)
    t = re.sub(r"<[^>]*think[^>]*>.*$", "", t, flags=re.S | re.I)
    ms = re.findall(r'"exploitable"\s*:\s*(true|false)', t, re.I)
    if ms:
        return ms[-1].lower() == "true"
    ms = re.findall(r'\b(true|false)\b', t, re.I)
    return ms[-1].lower() == "true" if ms else None


def load():
    global _tok, _model
    _tok = AutoTokenizer.from_pretrained(MODEL, trust_remote_code=True)
    _tok.padding_side = "left"
    if _tok.pad_token is None:
        _tok.pad_token = _tok.eos_token
    kw = dict(torch_dtype=torch.bfloat16, device_map="auto", trust_remote_code=True)
    if BITS in (4, 8):
        from transformers import BitsAndBytesConfig
        kw["quantization_config"] = (BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",
                                     bnb_4bit_compute_dtype=torch.bfloat16, bnb_4bit_use_double_quant=True)
                                     if BITS == 4 else BitsAndBytesConfig(load_in_8bit=True))
    try:
        _model = AutoModelForCausalLM.from_pretrained(MODEL, attn_implementation="sdpa", **kw)
    except Exception:
        _model = AutoModelForCausalLM.from_pretrained(MODEL, **kw)
    _model.eval()
    print(f">>> Экзекьютер загружен: {MODEL} (bits={BITS})", flush=True)


@app.get("/health")
def health():
    return "ok"


@app.post("/executor")
def executor():
    d = request.get_json(force=True) or {}
    cls = d.get("class", "?")
    code = (d.get("code") or "")[:11000]
    msgs = [{"role": "system", "content": SYS_EXEC.format(cls=cls)}, {"role": "user", "content": code}]
    try:
        prompt = _tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)
    except Exception:
        prompt = SYS_EXEC.format(cls=cls) + "\n\n" + code
    ids = _tok(prompt, return_tensors="pt", truncation=True, max_length=4096).to(_model.device)
    with torch.no_grad():
        g = _model.generate(**ids, max_new_tokens=MAXNEW, do_sample=False, pad_token_id=_tok.pad_token_id)
    gen = _tok.decode(g[0][ids.input_ids.shape[1]:], skip_special_tokens=True)
    expl = parse_expl(gen)
    chain = ""
    mc = re.search(r'"chain"\s*:\s*"([^"]*)"', gen)
    if mc:
        chain = mc.group(1)
    return jsonify({"exploitable": bool(expl), "verdict": "EXPLOITABLE" if expl else "NOT_EXPLOITABLE",
                    "chain": chain})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8904)
    a = ap.parse_args()
    load()
    app.run(host="127.0.0.1", port=a.port, threaded=False)


if __name__ == "__main__":
    main()
