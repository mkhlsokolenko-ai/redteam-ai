#!/usr/bin/env python3
"""
🟢 КЛАССИК-ДЕТЕКТОР через Ollama (llama.cpp) — кандидат на замену un-vLLM-абельной Gemma-12B-coder.
Ollama держит Gemma-2 soft-capping нативно (в отличие от vLLM+XFormers). Тонкий адаптер:
эндпоинты 1-в-1 с serve_gemma.py (/health, /classic, /classic_batch), внутри — вызов Ollama /api/chat.

Тот же SYS-промпт, что в serve_gemma_vllm.py → честное сравнение движков (Ollama vs vLLM) на одной модели.
Запуск: OLLAMA_MODEL=gemma2:9b .venv/bin/python serve_ollama_classic.py --port 8903
ENV: OLLAMA_URL (127.0.0.1:11434), OLLAMA_MODEL (gemma2:9b), OLLAMA_PARALLEL (8).
"""
import argparse, json, os, re, urllib.request
import concurrent.futures as cf
from flask import Flask, request, jsonify

OLLAMA = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")
MODEL = os.environ.get("OLLAMA_MODEL", "gemma2:9b")
PARALLEL = int(os.environ.get("OLLAMA_PARALLEL", "8"))
# gemma-4-coder — REASONING-модель. Для БЫСТРОГО детектора глушим CoT (think=false) → прямой JSON.
# Тогда reasoning не жрёт токены/время: num_predict 64 хватает на {"classes":[...]}.
NUM_PREDICT = int(os.environ.get("OLLAMA_NUMPREDICT", "64"))
THINK = os.environ.get("OLLAMA_THINK", "0") == "1"   # по умолчанию reasoning ВЫКЛ
CLASSIC = "a3_sqli, a3_secret_leak, a5_cmdi, a5_ssrf, b2_idor, b2_broken_authz, c1_missing_authz, c5_path_traversal"
SYS = ("Ты — детектор КЛАССИЧЕСКИХ уязвимостей (AppSec) в коде. По фрагменту определи, какие классы "
       f"уязвимой поверхности присутствуют из списка: {CLASSIC}. Помечай ПОВЕРХНОСТЬ (не обязательно "
       "эксплуатируемую — это решит другой агент). Если ничего — пустой список. "
       "Ответ строго JSON: {\"classes\": [<class_id или пусто>]}.")

app = Flask(__name__)


def _parse(gen):
    # reasoning-вывод содержит несколько {...}; берём последний валидный объект с "classes"
    for m in reversed(re.findall(r"\{[^{}]*\"classes\"[^{}]*\}", gen or "", re.S)):
        try:
            return list(json.loads(m).get("classes", []))
        except Exception:
            continue
    return []


def _one(code):
    # У Gemma НЕТ системной роли → сливаем инструкцию в единственный user-turn (иначе шаблон роняет system).
    if os.environ.get("OLLAMA_SYSROLE", "0") == "1":
        msgs = [{"role": "system", "content": SYS}, {"role": "user", "content": (code or "")[:4000]}]
    else:
        msgs = [{"role": "user", "content": SYS + "\n\nФРАГМЕНТ КОДА:\n" + (code or "")[:4000]}]
    payload = {"model": MODEL, "stream": False, "think": THINK,
               "options": {"temperature": 0, "num_predict": NUM_PREDICT},
               "messages": msgs}
    req = urllib.request.Request(OLLAMA + "/api/chat", data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=180) as r:
            d = json.load(r)
        m = d.get("message") or {}
        # reasoning-модель: JSON может быть в content ИЛИ в thinking-канале — парсим из обоих
        return _parse((m.get("content") or "") + "\n" + (m.get("thinking") or ""))
    except Exception:
        return []


@app.get("/health")
def health():
    return "ok"


@app.post("/classic")
def classic():
    code = (request.get_json(force=True) or {}).get("code", "")
    return jsonify({"classes": _one(code)})


@app.post("/classic_batch")
def classic_batch():
    items = (request.get_json(force=True) or {}).get("items", [])
    if not items:
        return jsonify({"results": []})
    codes = [it.get("code", "") for it in items]
    with cf.ThreadPoolExecutor(max_workers=PARALLEL) as ex:
        res = list(ex.map(_one, codes))
    return jsonify({"results": [{"classes": c} for c in res]})


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8903)
    a = ap.parse_args()
    print(f">>> Ollama классик-детектор: {MODEL} @ {OLLAMA} (parallel={PARALLEL})", flush=True)
    app.run(host="127.0.0.1", port=a.port, threaded=True)
