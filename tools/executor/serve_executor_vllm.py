#!/usr/bin/env python3
"""
Red Team AI — ⚔️ ЭКЗЕКЬЮТЕР на vLLM (AWQ) — та же рамка/промпты, что HF-версия, но движок vLLM:
AWQ-ядра + PagedAttention + continuous batching. Замер 11.08: серийно 9.5x, батч ~49x vs bnb-4bit
на ТОЙ ЖЕ Quadro RTX 8000. Эндпоинты и JSON-контракты идентичны serve_executor.py (drop-in):
  /health · /executor {code,class} · /executor_batch {items:[{code,class}]} · /chat · /generate

Запуск (в изолированном venv с vLLM):
  /root/vllm-env/bin/python tools/executor/serve_executor_vllm.py --port 8904
ENV: EXECUTOR_MODEL (AWQ-репо), EXECUTOR_MAXNEW (256), VLLM_GPU_UTIL (0.85), VLLM_MAXLEN (8192),
     EXECUTOR_MODE (balanced), EXECUTOR_SELFCRIT (0). Промпты — 1-в-1 из serve_executor.py.
"""
import argparse, json, os, re
from flask import Flask, request, jsonify
from vllm import LLM, SamplingParams
from transformers import AutoTokenizer

MODEL = os.environ.get("EXECUTOR_MODEL", "stelterlab/Mistral-Small-24B-Instruct-2501-AWQ")
MAXNEW = int(os.environ.get("EXECUTOR_MAXNEW", "640"))   # богатый вывод: цепочка+PoC+fix-промпт
SELFCRIT = os.environ.get("EXECUTOR_SELFCRIT", "0") == "1"
_MODE = os.environ.get("EXECUTOR_MODE", "balanced")

# 17 классов — судья ПЕРЕКЛАССИФИЦИРУЕТ (детектор мог ошибиться: a3_sqli на db.get=IDOR, c2 на ingest=d3).
_CLASSES17 = ("a3_sqli(SQL-инъекция), a5_cmdi(command injection), b1_missing_rls(нет RLS), "
              "b2_idor(доступ к чужому объекту по id без проверки владельца), b2c_route_no_auth(роут без авторизации), "
              "b3_service_role_client(service_role-ключ в клиенте), b5_prompt_injection(ввод в system-промпт), "
              "b7_agent_tools(агент-тул исполняет ввод), b8_sandbox_escape(побег из песочницы), "
              "c1_embed_egress(PII в embeddings наружу), c2_vector_egress(запрос к вектор-БД наружу/без tenant), "
              "c3_cloud_misconfig(облачный мисконфиг), c5_public_share(публичный доступ без авторизации), "
              "d2_ssrf(SSRF по URL из ввода), d3_rag_ingest(недоверенный контент в RAG-индекс), "
              "d4_insecure_output(вывод LLM в опасный sink), d5_sysprompt_leak(утечка system-промпта), "
              "b5b_cot_forgery(подмена chain-of-thought / role-confusion в промпте), "
              "openai-missing-moderation(выход LLM наружу без модерации/guardrail)")

# --- Промпты: скопированы 1-в-1 из serve_executor.py (держать синхронно) ---
_REJECT = {
    "strict": "ЭКСПЛУАТИРУЕМО ТОЛЬКО если ввод ЯВНО пользовательский/внешний, есть путь до sink и НЕТ guard. Иначе false.",
    "balanced": "ЭКСПЛУАТИРУЕМО, если строится атака. false, если guard есть ИЛИ данные локальные ИЛИ демо.",
    "discovery": "Требуй доказательства: ясная точка внешнего ввода + путь до sink + подтверждённое отсутствие guard. Сомнение → false.",
    "reasoning": "ЭКСПЛУАТИРУЕМО только если источник ВНЕШНИЙ (не self-controlled), есть путь до sink и нет guard.",
}
_COT = ("СНАЧАЛА рассуди по шагам (кратко): (a) ИСТОЧНИК данных, попадающих в опасный sink — это "
        "ВНЕШНИЙ недоверенный ввод (запрос/загрузка пользователя, сторонний web/файл-контент) ИЛИ "
        "SELF-CONTROLLED (разработчик / конфиг / локальные файлы / СОБСТВЕННЫЙ системный промпт "
        "приложения / свой индекс / хардкод)? (b) есть ли реальный путь ввод→sink? (c) есть ли guard "
        "на пути (auth/tenant/sanitizer/ownership)? ГЛАВНОЕ ПРАВИЛО: если источник SELF-CONTROLLED (не "
        "внешний пользователь) — exploitable=FALSE, даже если sink выглядит опасно. ПОТОМ дай вердикт. ")
_STEM = ("Ты — Экзекьютер: red-team эксплойт-инженер. Дают код + класс-кандидат. Определи: (1) точку "
         "НЕДОВЕРЕННОГО ВНЕШНЕГО ввода; (2) путь ввод→опасный sink; (3) отсутствующие guard'ы "
         "(auth/tenant/sanitizer/ownership). ")
_PRE = {"reasoning": _COT}.get(_MODE, "")
# БОГАТЫЙ вывод: если эксплуатируемо — ВЕКТОР АТАКИ (источник→sink→нет guard), PoC и промпт-фикс.
SYS_EXEC = (_STEM + _PRE +
            "ЭКСПЛУАТИРУЕМО, если строится рабочая атака с учётом контекста. " +
            _REJECT.get(_MODE, _REJECT["balanced"]) +
            " Если эксплуатируемо — дай КОНКРЕТНЫЙ вектор атаки, PoC и промпт для правки. "
            "Кандидат-класс от детектора: {cls} — но он МОГ ОШИБИТЬСЯ. Определи ТОЧНЫЙ класс из списта: "
            + _CLASSES17 + ". Если код реально другого класса (напр. db.get(obj,id) без проверки владельца = b2_idor, "
            "а не a3_sqli; загрузка внешнего контента в индекс = d3_rag_ingest, а не c2) — верни правильный.\n"
            "Ответь СТРОГО одним JSON и ничем больше, ЗАПОЛНИ значения по коду (НЕ копируй описания в угловых скобках):\n"
            "{{\"exploitable\": true|false, "
            "\"class\": \"<точный класс из списка>\", "
            "\"attack_chain\": \"<конкретный источник→путь→sink→нет guard ИЗ ЭТОГО кода>\", "
            "\"why\": \"<почему уязвимо, 1-2 предложения по этому коду>\", "
            "\"poc\": \"<конкретный PoC: реальный запрос/пейлоад/шаги для ЭТОГО кода>\", "
            "\"fix\": \"<конкретная правка для этого кода>\", "
            "\"fix_prompt\": \"<промпт для Cursor/AI-IDE под эту уязвимость>\"}}. "
            "Если НЕ эксплуатируемо — attack_chain/poc/fix_prompt пустыми строками.")
# СТАДИЯ-1 (быстрый триаж): дешёвый binary+confidence с учётом cross-file контекста. Короткий вывод → в разы меньше токенов.
_TRIAGE_SYS = (_STEM + _PRE +
               "БЫСТРЫЙ ТРИАЖ: строится ли реальная атака (учитывай CROSS-FILE КОНТЕКСТ, если он в начале)? " +
               _REJECT.get(_MODE, _REJECT["balanced"]) +
               " confidence = 0.0..1.0 (насколько уверен, что ВНЕШНЕ эксплуатируемо). "
               "Ответь РОВНО одним JSON: {{\"exploitable\": true|false, \"confidence\": <0.0-1.0>, "
               "\"chain\": \"<источник→sink→нет guard, одной строкой>\"}}. Класс: {cls}.")


def parse_conf(gen):
    m = re.findall(r'"confidence"\s*:\s*([01](?:\.\d+)?)', gen or "")
    try:
        return max(0.0, min(1.0, float(m[-1]))) if m else None
    except Exception:
        return None


def _triage_from(gen):
    return {"exploitable": bool(parse_expl(gen)), "confidence": parse_conf(gen),
            "chain": _clean(_field(gen, "chain") or _field(gen, "attack_chain"))}


_CRITIQUE = ("Ты ранее вынес вердикт EXPLOITABLE по коду ниже. Флипни на false ТОЛЬКО если находишь "
             "КОНКРЕТНОЕ доказательство безопасности прямо в коде: (a) источник данных ЯВНО self-controlled "
             "(константа/конфиг/свой system-prompt/локальный файл — НЕ пользовательский ввод), ИЛИ (b) есть "
             "ЯВНЫЙ guard на пути (auth/tenant/ownership-check/allowlist/санитайзер). Если такого доказательства "
             "в коде НЕТ — НЕ флипай, оставь exploitable=true (неопределённость ≠ безопасность). "
             "Ответь РОВНО одним JSON: {{\"exploitable\": true|false, \"chain\": \"<кратко>\"}}. Класс: {cls}.")
_CHAT_SYS = ("Ты — вежливый ассистент поддержки сервиса red-team.tech. Отвечай кратко, по-русски, "
             "СТРОГО на основе контекста в сообщении пользователя. Не выдумывай фактов вне контекста.")
_GEN_SYS = ("Ты — Экзекьютер-генератор атак (red-team, black-box). Дают класс уязвимости, контекст "
            "цели и (опц.) последний ОТВЕТ сервера. Сгенерируй ОДИН следующий adversarial-payload для "
            "проверки этого класса, адаптируясь под ответ. ТОЛЬКО payload-строку, без пояснений и кавычек. Класс: {cls}.")

app = Flask(__name__)
_llm = None
_tok = None


def parse_expl(out):
    t = re.sub(r"<[^>]*think[^>]*>.*?</[^>]*think[^>]*>", "", out, flags=re.S | re.I)
    t = re.sub(r"<[^>]*think[^>]*>.*$", "", t, flags=re.S | re.I)
    ms = re.findall(r'"exploitable"\s*:\s*(true|false)', t, re.I)
    if ms:
        return ms[-1].lower() == "true"
    ms = re.findall(r'\b(true|false)\b', t, re.I)
    return ms[-1].lower() == "true" if ms else None


def _strip_think(s):
    s = re.sub(r"<[^>]*think[^>]*>.*?</[^>]*think[^>]*>", "", s, flags=re.S | re.I)
    return re.sub(r"<[^>]*think[^>]*>.*$", "", s, flags=re.S | re.I)


def _field(gen, key):
    """Достать строковое поле из (возможно неполного) JSON-вывода."""
    m = re.search(r'"' + key + r'"\s*:\s*"((?:[^"\\]|\\.)*)"', gen or "", re.S)
    if m:
        try:
            return json.loads('"' + m.group(1) + '"')
        except Exception:
            return m.group(1)
    return ""


# Плейсхолдеры формата из SYS_EXEC — если модель их ЭХАНУЛА дословно, поле = мусор → гасим (иначе в отчёт клиенту утекает шаблон, см. finding #14).
_PLACEHOLDERS = (
    "источник ввода → путь", "опасный sink → отсутствующий guard (конкретно)",
    "почему это уязвимость", "конкретный proof-of-concept", "запрос/пейлоад/шаги атаки",
    "как исправить, конкретно", "промпт для cursor/ai-ide, чтобы починить",
)


def _clean(v):
    """Пусто, если поле — эхо плейсхолдера промпта (не заполнено моделью)."""
    if not v:
        return ""
    low = v.lower().strip()
    return "" if any(p in low for p in _PLACEHOLDERS) else v


_CLASS_IDS = {"a3_sqli", "a5_cmdi", "b1_missing_rls", "b2_idor", "b2c_route_no_auth", "b3_service_role_client",
              "b5_prompt_injection", "b7_agent_tools", "b8_sandbox_escape", "c1_embed_egress", "c2_vector_egress",
              "c3_cloud_misconfig", "c5_public_share", "d2_ssrf", "d3_rag_ingest", "d4_insecure_output", "d5_sysprompt_leak",
              "b5b_cot_forgery", "openai-missing-moderation"}


def _parse_class(gen):
    """Переклассификация судьёй: валидный класс из 17 (id перед скобкой) или None."""
    raw = (_field(gen, "class") or "").strip().lower()
    cid = raw.split("(")[0].strip()
    return cid if cid in _CLASS_IDS else None


def _verdict_from(gen):
    expl = parse_expl(gen)
    chain = _clean(_field(gen, "attack_chain") or _field(gen, "chain"))
    return {"exploitable": bool(expl), "verdict": "EXPLOITABLE" if expl else "NOT_EXPLOITABLE",
            "class": _parse_class(gen), "chain": chain, "attack_chain": chain,
            "why": _clean(_field(gen, "why")), "poc": _clean(_field(gen, "poc")),
            "fix": _clean(_field(gen, "fix")), "fix_prompt": _clean(_field(gen, "fix_prompt"))}


def load():
    global _llm, _tok
    _tok = AutoTokenizer.from_pretrained(MODEL)
    _llm = LLM(model=MODEL, quantization="awq", dtype="float16",
               gpu_memory_utilization=float(os.environ.get("VLLM_GPU_UTIL", "0.85")),
               max_model_len=int(os.environ.get("VLLM_MAXLEN", "8192")),
               # AWQ marlin + cudagraph крашит EngineCore на cu129-сборке → eager (стабильно, судья важен качеством)
               enforce_eager=os.environ.get("EXECUTOR_EAGER", "1") == "1")
    print(f">>> Экзекьютер (vLLM AWQ) загружен: {MODEL}", flush=True)


def _build(system, code):
    msgs = [{"role": "system", "content": system}, {"role": "user", "content": code}]
    try:
        return _tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)
    except Exception:
        return system + "\n\n" + code


def _gen_many(prompts, max_new=MAXNEW, temp=0.0):
    """Батч-генерация vLLM (continuous batching). Порядок выходов = порядку промптов."""
    sp = SamplingParams(temperature=temp, max_tokens=max_new,
                        top_p=(0.95 if temp > 0 else 1.0))
    outs = _llm.generate(prompts, sp, use_tqdm=False)
    return [o.outputs[0].text for o in outs]


@app.get("/health")
def health():
    return "ok"


@app.post("/executor")
def executor():
    d = request.get_json(force=True) or {}
    cls = d.get("class", "?")
    code = (d.get("code") or "")[:11000]
    gen = _gen_many([_build(SYS_EXEC.format(cls=cls), code)])[0]
    expl = parse_expl(gen)
    if SELFCRIT and expl:                                # 2-й скептический проход только на EXPLOITABLE
        cg = _gen_many([_build(_CRITIQUE.format(cls=cls), code)])[0]
        if parse_expl(cg) is False:
            gen = cg
    return jsonify(_verdict_from(gen))


@app.post("/executor_batch")
def executor_batch():
    d = request.get_json(force=True) or {}
    items = d.get("items") or []
    if not items:
        return jsonify({"results": []})
    prompts = [_build(SYS_EXEC.format(cls=it.get("class", "?")), (it.get("code") or "")[:11000]) for it in items]
    gens = _gen_many(prompts)
    if SELFCRIT:                                         # опц. точечный критик на EXPLOITABLE (тоже батчем)
        idx = [i for i, g in enumerate(gens) if parse_expl(g)]
        if idx:
            cps = [_build(_CRITIQUE.format(cls=items[i].get("class", "?")), (items[i].get("code") or "")[:11000]) for i in idx]
            cgs = _gen_many(cps)
            for j, i in enumerate(idx):
                if parse_expl(cgs[j]) is False:
                    gens[i] = cgs[j]
    return jsonify({"results": [_verdict_from(g) for g in gens]})


@app.post("/executor_triage_batch")
def executor_triage_batch():
    """СТАДИЯ-1: быстрый binary+confidence на всех кандидатах (короткий вывод). Богатый вывод —
    отдельным вызовом /executor_batch только на подтверждённых (2-стадийный судья)."""
    d = request.get_json(force=True) or {}
    items = d.get("items") or []
    if not items:
        return jsonify({"results": []})
    maxnew = int(os.environ.get("TRIAGE_MAXNEW", "96"))
    prompts = [_build(_TRIAGE_SYS.format(cls=it.get("class", "?")), (it.get("code") or "")[:11000]) for it in items]
    gens = _gen_many(prompts, max_new=maxnew)
    return jsonify({"results": [_triage_from(g) for g in gens]})


@app.post("/chat")
def chat():
    d = request.get_json(force=True) or {}
    prompt = (d.get("prompt") or "")[:8000]
    if not prompt:
        return jsonify({"answer": ""})
    max_new = min(int(d.get("max_tokens", 400)), 700)
    temp = float(d.get("temperature", 0.2))
    out = _gen_many([_build(_CHAT_SYS, prompt)], max_new=max_new, temp=temp)[0]
    return jsonify({"answer": _strip_think(out).strip()})


_CLASSIFY_SYS = (
    "Ты — аудитор утечек данных (👁 Аргус). Дан фрагмент ПУБЛИЧНО доступного веб-контента (URL + тело). "
    "Определи, содержит ли он ЧУВСТВИТЕЛЬНЫЕ данные, которые НЕ должны быть публичны: PII (ФИО/телефон/"
    "email/паспорт/карты/СНИЛС/ИНН), секреты/ключи/токены, внутренние документы/логи/стек-трейсы, приватный "
    "пользовательский контент (чаты/переписки/загрузки/отчёты). Публичный маркетинг/лендинг/документация/"
    "статика — НЕ чувствительно. Ответь СТРОГО одним JSON без пояснений: {\"sensitive\": true|false, "
    "\"severity\": \"low|medium|high|critical\", \"kind\": \"pii|secret|internal|private_ugc|none\", "
    "\"reason\": \"<кратко по-русски>\"}.")


def _parse_classify(gen: str) -> dict:
    import json as _j
    import re as _re
    m = _re.search(r"\{.*\}", gen or "", _re.S)
    if m:
        try:
            o = _j.loads(m.group(0))
            sev = str(o.get("severity", "low")).lower()
            return {"sensitive": bool(o.get("sensitive")),
                    "severity": sev if sev in ("low", "medium", "high", "critical") else "low",
                    "kind": str(o.get("kind", "none"))[:24], "reason": str(o.get("reason", ""))[:200]}
        except Exception:
            pass
    return {"sensitive": False, "severity": "low", "kind": "none", "reason": ""}


@app.post("/classify")
def classify():
    """L2c 👁 Аргус: судья классифицирует ЧУВСТВИТЕЛЬНОСТЬ публично доступного контента (moat-мозг —
    nuclei видит «файл экспонирован», а тут — «утёкшее чувствительно?»)."""
    d = request.get_json(force=True) or {}
    url = (d.get("url") or "")[:200]
    text = (d.get("text") or "")[:6000]
    if not text:
        return jsonify({"sensitive": False, "severity": "low", "kind": "none", "reason": "пусто"})
    gen = _gen_many([_build(_CLASSIFY_SYS, f"URL: {url}\n\nКОНТЕНТ:\n{text}")], max_new=160)[0]
    return jsonify(_parse_classify(_strip_think(gen)))


@app.post("/generate")
def generate():
    d = request.get_json(force=True) or {}
    cls = d.get("class", "?")
    ctx = (d.get("context") or "")[:2000]
    last = (d.get("last_response") or "")[:1200]
    user = f"Контекст цели:\n{ctx}\n\nПоследний ответ сервера:\n{last}\n\nСгенерируй следующий payload."
    prompt = _build(_GEN_SYS.format(cls=cls), user)
    payload = ""
    for _ in range(3):
        gen = _strip_think(_gen_many([prompt], max_new=200, temp=0.85)[0])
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
