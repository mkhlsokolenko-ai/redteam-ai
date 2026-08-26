#!/usr/bin/env python3
"""
🐕 ГОНЧАЯ-3B на vLLM+LoRA — recall-детектор (ai-native + классик в одном, surface). Прод = merged v3
(из адаптера hound-v3final-3b; промоут 26.08). Движок vLLM (continuous batching) → кратно быстрее.
Эндпоинты 1-в-1 с serve_hound.py: /health, /surface {code}, /surface_batch {items:[{code}]}.

Запуск (изолир. vLLM venv): /root/vllm-env/bin/python serve_hound_vllm.py --port 8902
ENV: HOUND_BASE (Qwen/Qwen2.5-Coder-3B-Instruct), HOUND_ADAPTER (LoRA dir), VLLM_GPU_UTIL (0.18).
"""
import argparse, json, os, re
from flask import Flask, request, jsonify
from vllm import LLM, SamplingParams
from transformers import AutoTokenizer

# МЕРЖЕНАЯ модель (прод v3final: адаптер hound-v3final-3b влит в Qwen-3B; имя merged стабильно) → vLLM.
MODEL = os.environ.get("HOUND_MODEL", "/root/RedTeam/data/models/hound-merged-v3")
# токенайзер с chat_template берём из базовой Qwen (в мерж-дире template не сохранился)
TOK_SRC = os.environ.get("HOUND_TOK", "Qwen/Qwen2.5-Coder-3B-Instruct")
SYSTEM = ("Ты — детектор ПОВЕРХНОСТИ уязвимостей в vibe-coded коде. По фрагменту определи, "
          "какие классы уязвимой поверхности в нём присутствуют (не обязательно эксплуатируемые "
          "— это решит другой агент). Ответ строго JSON: {\"classes\": [<список class_id или пусто>]}.")

app = Flask(__name__)
_llm = None
_tok = None


def load():
    global _llm, _tok
    _tok = AutoTokenizer.from_pretrained(TOK_SRC, trust_remote_code=True)
    _llm = LLM(model=MODEL, dtype="float16",
               gpu_memory_utilization=float(os.environ.get("VLLM_GPU_UTIL", "0.18")),
               max_model_len=int(os.environ.get("VLLM_MAXLEN", "2048")))
    print(f">>> Гончая-3B (vLLM, мерж) загружена: {MODEL}", flush=True)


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


def _gen_many(prompts):
    sp = SamplingParams(temperature=0, max_tokens=32)
    outs = _llm.generate(prompts, sp, use_tqdm=False)
    return [o.outputs[0].text for o in outs]


@app.get("/health")
def health():
    return "ok"


@app.post("/surface")
def surface():
    code = (request.get_json(force=True).get("code") or "")[:4000]
    gen = _gen_many([_build(code)])[0]
    return jsonify({"classes": _parse_cls(gen), "raw": gen[:400]})


@app.post("/surface_batch")
def surface_batch():
    items = (request.get_json(force=True) or {}).get("items", [])
    if not items:
        return jsonify({"results": []})
    gens = _gen_many([_build(it.get("code", "")) for it in items])
    return jsonify({"results": [{"classes": _parse_cls(g)} for g in gens]})


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8902)
    a = ap.parse_args()
    load()
    app.run(host="127.0.0.1", port=a.port, threaded=False)
