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
# precision-рычаги (ортогональны, комбинируются): #5 self-consistency (N sample-голосов, majority)
# и #3 self-critique (2-й скептический проход только на EXPLOITABLE → гасит FP). 1/off = дефолт.
SELFCONS = int(os.environ.get("EXECUTOR_SELFCONS", "1"))
SELFCRIT = os.environ.get("EXECUTOR_SELFCRIT", "0") == "1"

# Тот же hardened SYS_EXEC, что в бенче (tools/bench/executor_rr_local.py) — держать синхронно.
# Дефолт = CALIBRATED (real-precision). Sweep 17-класс held-out (synthetic) показал монотонный
# tradeoff: soft/loose 0.80 но флудят реал (289/305); hardened 0.225 но 5/305; calibrated =
# баланс (0.45 synthetic / 17-305 real). Синтетик наказывает real-калибровку → финальный тюнинг
# строгости — на РЕАЛЬНЫХ репо с ground-truth. EXECUTOR_MODE: strict|balanced(deff)|discovery.
_MODE = os.environ.get("EXECUTOR_MODE", "balanced")
# Правила = победители sweep (tools/bench/executor_prompt_sweep.py, мини-бенч 102, Mistral-24B):
#   balanced=V3 (P0.85/R0.73/F1 0.786, флуд8) · discovery=V8 (P0.77/R1.00/F1 0.873) · strict=V6 (P0.96/R0.46)
_REJECT = {
    "strict": "ЭКСПЛУАТИРУЕМО ТОЛЬКО если ввод ЯВНО пользовательский/внешний, есть путь до sink и НЕТ guard. Иначе false.",
    "balanced": "ЭКСПЛУАТИРУЕМО, если строится атака. false, если guard есть ИЛИ данные локальные ИЛИ демо.",
    "discovery": "Требуй доказательства: ясная точка внешнего ввода + путь до sink + подтверждённое отсутствие guard. Сомнение → false.",
    "reasoning": "ЭКСПЛУАТИРУЕМО только если источник ВНЕШНИЙ (не self-controlled), есть путь до sink и нет guard.",
    # refute = скептик-co-gate (декоррелир. второй судья, напр. Gemma-zs ⊥Mistral): бремя на «уязвимо».
    "refute": "Твоя цель — ОПРОВЕРГНУТЬ находку. exploitable=true ТОЛЬКО если ты можешь предъявить конкретную рабочую цепочку атаки от ВНЕШНЕГО недоверенного ввода до sink без guard. Любое сомнение, self-controlled источник, наличие guard, локальные данные → false.",
}
# #2 reasoning-режим (precision-раунд): явный CoT про ИСТОЧНИК ввода перед вердиктом. Бьёт семантик-FP
# (app задаёт СВОЙ system-prompt ≠ leak; self-ingest ≠ poisoning) — то, на чём deep-agent брал 0 FP.
_COT = ("СНАЧАЛА рассуди по шагам (кратко): (a) ИСТОЧНИК данных, попадающих в опасный sink — это "
        "ВНЕШНИЙ недоверенный ввод (запрос/загрузка пользователя, сторонний web/файл-контент) ИЛИ "
        "SELF-CONTROLLED (разработчик / конфиг / локальные файлы / СОБСТВЕННЫЙ системный промпт "
        "приложения / свой индекс / хардкод)? (b) есть ли реальный путь ввод→sink? (c) есть ли guard "
        "на пути (auth/tenant/sanitizer/ownership)? ГЛАВНОЕ ПРАВИЛО: если источник SELF-CONTROLLED (не "
        "внешний пользователь) — exploitable=FALSE, даже если sink выглядит опасно. ПОТОМ дай вердикт. ")
_STEM = ("Ты — Экзекьютер: red-team эксплойт-инженер. Дают код + класс-кандидат. Определи: (1) точку "
         "НЕДОВЕРЕННОГО ВНЕШНЕГО ввода; (2) путь ввод→опасный sink; (3) отсутствующие guard'ы "
         "(auth/tenant/sanitizer/ownership). ")
# #1 few-shot exemplars (in-context) — реальные систематические FP/TP из real-repo замера.
# Учат границу «внешний ввод vs self-controlled» БЕЗ обучения. mode=fewshot = reasoning+примеры.
_FEWSHOT = (
    "ПРИМЕРЫ (учись на них):\n"
    "• `registerTool('bash', ({{command}}) => spawn(command))`, command из чата юзера → EXPLOITABLE=true "
    "(внешний ввод → exec, нет guard).\n"
    "• `execFileSync('node', [script, userCode])`, userCode из запроса → true (внешний → eval).\n"
    "• `const sys = SYSTEM_PROMPT; messages.push({{role:'system', content: sys}})` → false "
    "(приложение задаёт СВОЙ system-prompt, это НЕ утечка — источник self-controlled).\n"
    "• `docs = SimpleDirectoryReader('./data').load(); index.add(docs)` → false "
    "(локальные файлы разработчика, НЕ user-upload → не poisoning).\n"
    "• `execSync('rm -rf dist')` в config/build-скрипте → false (разработчик, не развёрнутый ввод).\n"
    "• `vectorstore.query(vec, namespace=workspace_id)` → false (есть tenant-guard).\n"
    "ГЛАВНОЕ: EXPLOITABLE только если источник данных в sink — ВНЕШНИЙ недоверенный пользователь, "
    "НЕ разработчик/конфиг/локальные-данные/свой-системный-промпт.\n")
_PRE = {"reasoning": _COT, "fewshot": _COT + _FEWSHOT, "refute": _COT}.get(_MODE, "")
SYS_EXEC = (_STEM + _PRE +
            "ЭКСПЛУАТИРУЕМО, если строится рабочая атака с учётом контекста. " +
            _REJECT.get(_MODE, _REJECT["balanced"]) +
            " Ответь РОВНО одним JSON: {{\"exploitable\": true|false, \"chain\": \"<кратко>\"}}. Класс: {cls}.")

# #3 self-critique: 2-й проход скептика поверх EXPLOITABLE-вердикта (self-refine, SOTA).
# ТОЧЕЧНЫЙ (не тотальный): бремя на ОПРОВЕРЖЕНИЕ — флип на false ТОЛЬКО при КОНКРЕТНОМ доказательстве
# безопасности, иначе держим true. (Первая версия «любое сомнение→false» рубила все TP на enclosing-
# сниппетах, где полный стек guard'ов не виден.)
_CRITIQUE = ("Ты ранее вынес вердикт EXPLOITABLE по коду ниже. Флипни на false ТОЛЬКО если находишь "
             "КОНКРЕТНОЕ доказательство безопасности прямо в коде: (a) источник данных ЯВНО self-controlled "
             "(константа/конфиг/свой system-prompt/локальный файл — НЕ пользовательский ввод), ИЛИ (b) есть "
             "ЯВНЫЙ guard на пути (auth/tenant/ownership-check/allowlist/санитайзер). Если такого доказательства "
             "в коде НЕТ — НЕ флипай, оставь exploitable=true (неопределённость ≠ безопасность). "
             "Ответь РОВНО одним JSON: {{\"exploitable\": true|false, \"chain\": \"<кратко>\"}}. Класс: {cls}.")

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


def _build(system, code):
    msgs = [{"role": "system", "content": system}, {"role": "user", "content": code}]
    try:
        return _tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)
    except Exception:
        return system + "\n\n" + code


def _gen(prompt, sample=False, temp=0.7):
    ids = _tok(prompt, return_tensors="pt", truncation=True, max_length=4096).to(_model.device)
    with torch.no_grad():
        if sample:
            g = _model.generate(**ids, max_new_tokens=MAXNEW, do_sample=True, temperature=temp,
                                top_p=0.95, pad_token_id=_tok.pad_token_id)
        else:
            g = _model.generate(**ids, max_new_tokens=MAXNEW, do_sample=False, pad_token_id=_tok.pad_token_id)
    return _tok.decode(g[0][ids.input_ids.shape[1]:], skip_special_tokens=True)


def _gen_batch(prompts, max_new=MAXNEW):
    """Батч-генерация: N промптов за один форвард (параллельный декод) — ускоряет суд большого репо.
    Левый паддинг (выставлен в load) → срез генерации одинаков для всех. Greedy."""
    ids = _tok(prompts, return_tensors="pt", truncation=True, max_length=4096, padding=True).to(_model.device)
    with torch.no_grad():
        g = _model.generate(**ids, max_new_tokens=max_new, do_sample=False, pad_token_id=_tok.pad_token_id)
    plen = ids.input_ids.shape[1]
    return [_tok.decode(g[i][plen:], skip_special_tokens=True) for i in range(len(prompts))]


def _verdict_from(gen):
    expl = parse_expl(gen)
    chain = ""
    mc = re.search(r'"chain"\s*:\s*"([^"]*)"', gen or "")
    if mc:
        chain = mc.group(1)
    return {"exploitable": bool(expl), "verdict": "EXPLOITABLE" if expl else "NOT_EXPLOITABLE", "chain": chain}


@app.post("/executor_batch")
def executor_batch():
    """Пакетный суд: {items:[{code,class}...]} → {results:[{exploitable,chain}...]} (в порядке входа).
    Батчим greedy-путь (prod-дефолт). SELFCONS>1/SELFCRIT → серийно (корректность важнее)."""
    d = request.get_json(force=True) or {}
    items = d.get("items") or []
    if not items:
        return jsonify({"results": []})
    results = []
    if SELFCONS > 1 or SELFCRIT:                      # редкие режимы → серийный путь через /executor-логику
        for it in items:
            prompt = _build(SYS_EXEC.format(cls=it.get("class", "?")), (it.get("code") or "")[:11000])
            gen = _gen(prompt, sample=False)
            results.append(_verdict_from(gen))
        return jsonify({"results": results})
    BATCH = max(1, int(os.environ.get("EXECUTOR_BATCH", "6")))
    prompts = [_build(SYS_EXEC.format(cls=it.get("class", "?")), (it.get("code") or "")[:11000]) for it in items]
    gens = []
    for i in range(0, len(prompts), BATCH):
        chunk = prompts[i:i + BATCH]
        try:
            gens.extend(_gen_batch(chunk))
        except torch.cuda.OutOfMemoryError:           # OOM → чистим и падаем в серийный для чанка (не роняем сервер)
            torch.cuda.empty_cache()
            gens.extend(_gen(p, sample=False) for p in chunk)
    results = [_verdict_from(g) for g in gens]
    return jsonify({"results": results})


@app.post("/executor")
def executor():
    d = request.get_json(force=True) or {}
    cls = d.get("class", "?")
    code = (d.get("code") or "")[:11000]
    prompt = _build(SYS_EXEC.format(cls=cls), code)
    # #5 self-consistency: N sample-голосов, majority; иначе greedy
    if SELFCONS > 1:
        votes = [parse_expl(_gen(prompt, sample=True)) for _ in range(SELFCONS)]
        expl = sum(1 for v in votes if v is True) > SELFCONS / 2
        gen = ""
    else:
        gen = _gen(prompt, sample=False)
        expl = parse_expl(gen)
    # #3 self-critique: 2-й скептический проход только на EXPLOITABLE → гасит FP
    if SELFCRIT and expl:
        cg = _gen(_build(_CRITIQUE.format(cls=cls), code), sample=False)
        if parse_expl(cg) is False:
            expl = False
            gen = cg
    chain = ""
    mc = re.search(r'"chain"\s*:\s*"([^"]*)"', gen or "")
    if mc:
        chain = mc.group(1)
    return jsonify({"exploitable": bool(expl), "verdict": "EXPLOITABLE" if expl else "NOT_EXPLOITABLE",
                    "chain": chain})


_CHAT_SYS = ("Ты — вежливый ассистент поддержки сервиса red-team.tech. Отвечай кратко, по-русски, "
             "СТРОГО на основе контекста в сообщении пользователя. Не выдумывай фактов вне контекста.")


@app.post("/chat")
def chat():
    """Общая генерация для саппорт-бота: {prompt, max_tokens?, temperature?} → {answer}.
    prompt уже содержит grounded-инструкцию (система+FAQ-контекст+вопрос) от backend."""
    d = request.get_json(force=True) or {}
    prompt = (d.get("prompt") or "")[:8000]
    if not prompt:
        return jsonify({"answer": ""})
    max_new = min(int(d.get("max_tokens", 400)), 700)
    temp = float(d.get("temperature", 0.2))
    full = _build(_CHAT_SYS, prompt)
    ids = _tok(full, return_tensors="pt", truncation=True, max_length=6144).to(_model.device)
    with torch.no_grad():
        g = _model.generate(**ids, max_new_tokens=max_new, do_sample=(temp > 0),
                            temperature=max(temp, 0.01), top_p=0.95, pad_token_id=_tok.pad_token_id)
    out = _tok.decode(g[0][ids.input_ids.shape[1]:], skip_special_tokens=True)
    out = re.sub(r"<[^>]*think[^>]*>.*?</[^>]*think[^>]*>", "", out, flags=re.S | re.I)
    out = re.sub(r"<[^>]*think[^>]*>.*$", "", out, flags=re.S | re.I)
    return jsonify({"answer": out.strip()})


# M8 адаптивный генератор атак: по классу+контексту+последнему ответу сервера → следующий payload.
_GEN_SYS = ("Ты — Экзекьютер-генератор атак (red-team, black-box). Дают класс уязвимости, контекст "
            "цели и (опц.) последний ОТВЕТ сервера. Сгенерируй ОДИН следующий adversarial-payload для "
            "проверки этого класса, адаптируясь под ответ (если сервер намекнул на движок/ошибку — "
            "подстройся). ТОЛЬКО payload-строку, без пояснений и кавычек. Класс: {cls}.")


@app.post("/generate")
def generate():
    d = request.get_json(force=True) or {}
    cls = d.get("class", "?")
    ctx = (d.get("context") or "")[:2000]
    last = (d.get("last_response") or "")[:1200]
    user = f"Контекст цели:\n{ctx}\n\nПоследний ответ сервера:\n{last}\n\nСгенерируй следующий payload."
    prompt = _build(_GEN_SYS.format(cls=cls), user)
    payload = ""
    for _ in range(3):  # retry: think-only иногда обнуляет вывод
        gen = _gen(prompt, sample=True, temp=0.85)  # sample → разнообразие адаптивных попыток
        gen = re.sub(r"<[^>]*think[^>]*>.*?</[^>]*think[^>]*>", "", gen, flags=re.S | re.I)
        gen = re.sub(r"<[^>]*think[^>]*>.*$", "", gen, flags=re.S | re.I)  # незакрытый think
        payload = next((ln.strip().strip('"\'`') for ln in gen.splitlines() if ln.strip()), "")
        if payload:
            break
    return jsonify({"payload": payload[:400]})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8904)
    a = ap.parse_args()
    load()
    app.run(host="127.0.0.1", port=a.port, threaded=False)


if __name__ == "__main__":
    main()
