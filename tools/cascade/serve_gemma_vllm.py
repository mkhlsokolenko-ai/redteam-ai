#!/usr/bin/env python3
"""
🔵 GEMMA-12B классик-детектор на vLLM (bitsandbytes inflight-4bit) — continuous batching вместо
серийного HF. Тот же кастомный файнтюн (видит классику a3/a5/b2), но vLLM-движок. Эндпоинты
1-в-1 с serve_gemma.py: /health, /classic {code}, /classic_batch {items:[{code}]}.

Запуск: /root/vllm-env/bin/python serve_gemma_vllm.py --port 8903
ENV: GEMMA_BASE (репо), VLLM_GPU_UTIL (0.22), VLLM_MAXLEN (2048).
"""
import argparse, json, os, re
from flask import Flask, request, jsonify
from vllm import LLM, SamplingParams
from transformers import AutoTokenizer

# Стандартная Gemma-2 (vLLM-совместимая арх Gemma2) + AWQ. Классик-детекция zero-shot,
# поэтому подходит стоковая it-модель (не кастомный gemma4_unified, который vLLM не грузит).
MODEL = os.environ.get("GEMMA_BASE", "solidrust/gemma-2-9b-it-AWQ")
QUANT = os.environ.get("GEMMA_QUANT", "awq")
CLASSIC = "a3_sqli, a3_secret_leak, a5_cmdi, a5_ssrf, b2_idor, b2_broken_authz, c1_missing_authz, c5_path_traversal"
SYS = ("Ты — детектор КЛАССИЧЕСКИХ уязвимостей (AppSec) в коде. По фрагменту определи, какие классы "
       f"уязвимой поверхности присутствуют из списка: {CLASSIC}. Помечай ПОВЕРХНОСТЬ (не обязательно "
       "эксплуатируемую — это решит другой агент). Если ничего — пустой список. "
       "Ответ строго JSON: {\"classes\": [<class_id или пусто>]}.")

app = Flask(__name__)
_llm = None
_tok = None


def load():
    global _llm, _tok
    _tok = AutoTokenizer.from_pretrained(MODEL, trust_remote_code=True)
    _llm = LLM(model=MODEL, quantization=QUANT, dtype="float16",
               gpu_memory_utilization=float(os.environ.get("VLLM_GPU_UTIL", "0.22")),
               max_model_len=int(os.environ.get("VLLM_MAXLEN", "2048")),
               # AWQ marlin + cudagraph крашит EngineCore на cu129-сборке → eager
               enforce_eager=os.environ.get("VLLM_EAGER", "1") == "1")
    print(f">>> Gemma (vLLM {QUANT}) загружена: {MODEL}", flush=True)


def _parse(gen):
    m = re.search(r"\{.*\}", gen, re.S)
    if m:
        try:
            return list(json.loads(m.group(0)).get("classes", []))
        except Exception:
            pass
    return []


def _build(code):
    msgs = [{"role": "system", "content": SYS}, {"role": "user", "content": (code or "")[:4000]}]
    try:
        return _tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)
    except Exception:
        return SYS + "\n\n" + (code or "")[:4000]


def _gen_many(prompts):
    sp = SamplingParams(temperature=0, max_tokens=24)
    outs = _llm.generate(prompts, sp, use_tqdm=False)
    return [o.outputs[0].text for o in outs]


@app.get("/health")
def health():
    return "ok"


@app.post("/classic")
def classic():
    code = (request.get_json(force=True) or {}).get("code", "")
    return jsonify({"classes": _parse(_gen_many([_build(code)])[0])})


@app.post("/classic_batch")
def classic_batch():
    items = (request.get_json(force=True) or {}).get("items", [])
    if not items:
        return jsonify({"results": []})
    gens = _gen_many([_build(it.get("code", "")) for it in items])
    return jsonify({"results": [{"classes": _parse(g)} for g in gens]})


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8903)
    a = ap.parse_args()
    load()
    app.run(host="127.0.0.1", port=a.port, threaded=False)
