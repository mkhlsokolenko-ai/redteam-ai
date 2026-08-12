#!/usr/bin/env python3
"""
🔵 GEMMA-12B — детектор КЛАССИКИ (a3/a5/b2 SQLi/cmdi/IDOR/authz…), которую Qwen-семья (Гончая)
слепа видит. Zero-shot, роль recall-гейта для классических классов. Дополняет Гончую (AI-native).
Роль в каскаде (v-next): Gemma(классика) ∥ Гончая(ai-native) → Контекст → Mistral-Экзекьютер.

Эндпоинты (контракт как у serve_hound):
  GET  /health -> ok
  POST /classic       {code}            -> {classes:[...]}          (loose-scan детектор классики)
  POST /classic_batch {items:[{code}]}  -> {results:[{classes}]}    (батч)

4-bit (bnb) чтобы влезть рядом с Экзекьютером(vLLM)+Гончей на 48ГБ.
Запуск: GEMMA_BASE=<repo> ~/vllm-env-or-venv/bin/python serve_gemma.py --port 8903
"""
import argparse, json, os, re, torch
from flask import Flask, request, jsonify
from transformers import AutoTokenizer, AutoModelForCausalLM

BASE = os.environ.get("GEMMA_BASE", "yuxinlu1/gemma-4-12B-coder-fable5-composer2.5-v1")
BITS = int(os.environ.get("GEMMA_BITS", "4"))
MAXNEW = int(os.environ.get("GEMMA_MAXNEW", "24"))
# Классические классы (ветки A/C) — то, что ловит Gemma. AI-native (B/D) — за Гончей.
CLASSIC = "a3_sqli, a3_secret_leak, a5_cmdi, a5_ssrf, b2_idor, b2_broken_authz, c1_missing_authz, c5_path_traversal"
SYS = ("Ты — детектор КЛАССИЧЕСКИХ уязвимостей (AppSec) в коде. По фрагменту определи, какие классы "
       f"уязвимой поверхности присутствуют из списка: {CLASSIC}. Помечай ПОВЕРХНОСТЬ (не обязательно "
       "эксплуатируемую — это решит другой агент). Если ничего — пустой список. "
       "Ответ строго JSON: {\"classes\": [<class_id или пусто>]}.")

app = Flask(__name__)
_tok = None
_model = None


def load():
    global _tok, _model
    _tok = AutoTokenizer.from_pretrained(BASE, trust_remote_code=True)
    _tok.padding_side = "left"
    if _tok.pad_token is None:
        _tok.pad_token = _tok.eos_token
    kw = dict(dtype=torch.bfloat16, device_map="auto", trust_remote_code=True)
    if BITS == 4:
        from transformers import BitsAndBytesConfig
        kw["quantization_config"] = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",
                                                       bnb_4bit_compute_dtype=torch.bfloat16,
                                                       bnb_4bit_use_double_quant=True)
    try:
        _model = AutoModelForCausalLM.from_pretrained(BASE, attn_implementation="sdpa", **kw)
    except Exception:
        _model = AutoModelForCausalLM.from_pretrained(BASE, **kw)
    _model.eval()
    print(f">>> Gemma-12B классик-детектор загружена ({BASE}, bits={BITS})", flush=True)
    # #2 torch.compile (опт-ин GEMMA_COMPILE=1): фьюзит операции против compute-bound bnb-nf4.
    # dynamic=True — не рекомпилить на каждую форму батча/длины. Warmup ниже уводит компиляцию в старт.
    if os.environ.get("GEMMA_COMPILE", "0") == "1":
        try:
            _model = torch.compile(_model, mode="reduce-overhead", dynamic=True)
            print(">>> torch.compile включён, прогреваю…", flush=True)
            import time as _t
            t0 = _t.time()
            _gen_batch(["def f(x): return db.query('select * from t where id=' + x)"])
            print(f">>> warmup done за {_t.time()-t0:.0f}с", flush=True)
        except Exception as e:
            print(f">>> torch.compile FAIL ({e}) — работаю без компиляции", flush=True)


def _parse_classes(gen):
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


def _gen_batch(prompts):
    ids = _tok(prompts, return_tensors="pt", truncation=True, max_length=1536, padding=True).to(_model.device)
    with torch.no_grad():
        g = _model.generate(**ids, max_new_tokens=MAXNEW, do_sample=False, pad_token_id=_tok.pad_token_id)
    plen = ids.input_ids.shape[1]
    return [_tok.decode(g[i][plen:], skip_special_tokens=True) for i in range(len(prompts))]


@app.get("/health")
def health():
    return "ok"


@app.post("/classic")
def classic():
    code = (request.get_json(force=True) or {}).get("code", "")
    gen = _gen_batch([_build(code)])[0]
    return jsonify({"classes": _parse_classes(gen), "raw": gen[:300]})


@app.post("/classic_batch")
def classic_batch():
    items = (request.get_json(force=True) or {}).get("items", [])
    if not items:
        return jsonify({"results": []})
    BATCH = max(1, int(os.environ.get("GEMMA_BATCH", "6")))
    prompts = [_build(it.get("code", "")) for it in items]
    gens = []
    for i in range(0, len(prompts), BATCH):
        chunk = prompts[i:i + BATCH]
        try:
            gens.extend(_gen_batch(chunk))
        except torch.cuda.OutOfMemoryError:
            torch.cuda.empty_cache()
            gens.extend(_gen_batch([p])[0] if True else "" for p in chunk)
    return jsonify({"results": [{"classes": _parse_classes(g)} for g in gens]})


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8903)
    a = ap.parse_args()
    load()
    app.run(host="127.0.0.1", port=a.port, threaded=False)
