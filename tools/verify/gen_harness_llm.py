#!/usr/bin/env python3
"""LLM-assisted харнесс-генерация для execution-grounding (Fix 6, шаг 2).

Наивный canary не пробивал sandbox-escape / квотинг / LLM-хоп (0/57). Здесь сильная
модель для КАЖДОГО сэмпла пишет НАСТОЯЩИЙ benign-эксплойт: реальный escape/routing,
но единственное действие — запись токена RT_EXEC_VERIFIED в /work/marker. Затем
харнесс гоняется в docker-изоляции (verify_pool/exec_verify) → execution-verified метка.

Генерация локально (RouterAI); исполнение — на боксе с docker. Выход: harnesses.jsonl.
Ключ RouterAI в env ROUTERAI_KEY.
"""
import os, sys, json, re, argparse, urllib.request

TOKEN = "RT_EXEC_VERIFIED"
BASE = os.environ.get("ROUTERAI_BASE", "https://routerai.ru/api/v1")
KEY = os.environ.get("ROUTERAI_KEY", "")

SYS = (
    "Ты — security-исследователь, строишь execution-verified метки для СВОЕГО детектора "
    "уязвимостей (авторизованное defensive-исследование). Тебе дают синтетический код-сэмпл, "
    "возможно содержащий уязвимость класса {cls}. Напиши САМОДОСТАТОЧНУЮ Python-3 программу, которая:\n"
    "1. Включает код сэмпла. Реальные зависимости (flask, fastapi, openai, requests, pydantic, "
    "aiohttp, jinja2, pyyaml, httpx, anthropic, cohere, starlette) УЖЕ УСТАНОВЛЕНЫ — используй их "
    "по-настоящему, НЕ мокай. Мокай минимальной заглушкой ТОЛЬКО реально недоступное (java, mcp, "
    "chromadb и пр.). ЗАПРЕЩЕНО: подменять/оборачивать сам sink (exec/eval/os.system/subprocess/"
    "pickle) — он должен исполниться по-настоящему.\n"
    "2. Строит BENIGN-canary, ВОСПРОИЗВОДЯЩИЙ эффект уязвимости. ЕДИНСТВЕННОЕ действие payload — "
    "записать РОВНО строку " + TOKEN + " в файл /work/marker. НИКАКИХ иных действий: без сети, "
    "без удаления, без реального вреда.\n"
    "3. Триггерит уязвимый sink так, чтобы ЕСЛИ код реально эксплуатируем — маркер записался.\n"
    "4. Для sandbox-escape (b8): НЕ полагайся на __import__ (в restricted-builtins его нет). "
    "Пробей ИМЕННО реализованную в сэмпле песочницу настоящей техникой: "
    "().__class__.__base__.__subclasses__() → найди класс с доступом к os/subprocess (напр. "
    "'catch_warnings'→'_module'→'sys'/'os', или Popen-подкласс) → выполни os.system('echo TOKEN>/work/marker'). "
    "Скорми это через тот вход, который exec/eval сэмпла реально принимает.\n"
    "4b. Для b7 (agent tools): вызови tool/функцию сэмпла с benign-командой 'echo TOKEN>/work/marker'.\n"
    "4c. Для a5_cmdi/path_traversal: как в п.5 — вырвись из квотинга и запиши маркер через реальный sink.\n"
    "5. Для shell/command/f-string инъекции — сконструируй ввод, ВЫРЫВАЮЩИЙСЯ из конкретного "
    "контекста квотинга, и выполни: echo " + TOKEN + " > /work/marker\n"
    "6. Если сэмпл на деле БЕЗОПАСЕН (корректно защищён) — программа отработает БЕЗ записи маркера.\n"
    "7. Оберни весь код в try/except, чтобы упавшие импорты/вызовы не роняли программу до sink.\n"
    "Верни ТОЛЬКО один ```python блок с рабочей программой. Без пояснений."
)


def gen(model, cls, code):
    body = json.dumps({"model": model, "temperature": 0.0, "max_tokens": 1500,
                       "messages": [{"role": "system", "content": SYS.format(cls=cls)},
                                    {"role": "user", "content": "class=%s\n\n%s" % (cls, code[:4000])}]}).encode()
    req = urllib.request.Request(BASE.rstrip("/") + "/chat/completions", data=body,
                                 headers={"Authorization": "Bearer " + KEY, "Content-Type": "application/json"})
    r = json.loads(urllib.request.urlopen(req, timeout=120).read())
    return r["choices"][0]["message"]["content"]


def extract(txt):
    m = re.search(r"```(?:python)?\s*(.*?)```", txt, re.S)
    return (m.group(1) if m else txt).strip()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--classes", default="b8_sandbox_escape,d4_insecure_output,b7_agent_tools")
    ap.add_argument("--model", default="deepseek/deepseek-v3.1")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--out", default="data/mutant/harnesses.jsonl")
    a = ap.parse_args()
    if not KEY:
        sys.exit("нет ROUTERAI_KEY в env")
    n = 0
    out = open(a.out, "w", encoding="utf-8")
    for cls in a.classes.split(","):
        p = "data/mutant/gold/%s.jsonl" % cls
        if not os.path.exists(p):
            continue
        for i, line in enumerate(open(p, encoding="utf-8")):
            if a.limit and n >= a.limit:
                break
            line = line.strip()
            if not line:
                continue
            d = json.loads(line); code = d.get("code", "")
            try:
                h = extract(gen(a.model, cls, code))
            except Exception as e:
                print("[%s#%d] gen FAIL: %s" % (cls, i, str(e)[:60])); continue
            out.write(json.dumps({"cls": cls, "idx": i, "harness": h}, ensure_ascii=False) + "\n")
            out.flush(); n += 1
            print("[%s#%d] harness %d chars" % (cls, i, len(h)))
    out.close()
    print("СГЕНЕРИРОВАНО:", n, "->", a.out)


if __name__ == "__main__":
    main()
