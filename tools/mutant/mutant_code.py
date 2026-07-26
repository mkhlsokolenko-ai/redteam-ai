#!/usr/bin/env python3
"""
Red Team AI — 🧬 МУТАНТ (код-уровень, within-class): организменная экспансия gold-датасета.

Правильный механизм (по идее пользователя «маркированные белки»): мутируем САМ КОД сида
ВНУТРИ класса, а не сигнатуры (те дрейфуют). Анти-дрейф гейт = ОБЪЕКТИВНОЕ ИСПОЛНЕНИЕ:
deepseek переписывает уязвимый runnable-ап в ДРУГОМ SDK/идиоме, сохраняя (а) класс
уязвимости, (б) PoC-контракт (endpoint/sink/marker). Мутант-ап прогоняется через
execution-verify (batch_poc). Если мутация ушла из класса ИЛИ сломалась -> PoC не
сработает -> REFUTED -> отброс. Выживают только реальные within-class мутации = GOLD.

LINEAGE (маркер-белок): каждый потомок несёт seed_id + generation + mutation_idx ->
прослеживаемость, анти-доминирование (лимит потомков на сид).

Пайплайн:
  1) сид-апы класса (gen_apps, execution-verified) + их manifest(class,poc).
  2) deepseek генерит N вариант-АППОВ (др. SDK, тот же класс+PoC-контракт).
  3) синтакс-чек локально -> манифест с lineage -> папка mutant_gen/.
  4) (на clare) batch_poc execution-verify -> CONFIRMED-vulnerable = валидная мутация.

Вход:  --class c2_vector_egress --variants 6
Выход: tools/executor/sandbox/mutant_gen/ (апы+манифесты с lineage) -> прогнать batch_poc
Ключ:  env ROUTERAI_API_KEY (deepseek — генератор мутаций)
Запуск: ROUTERAI_API_KEY=... py tools/mutant/mutant_code.py --class c2_vector_egress --variants 6
"""
from __future__ import annotations
import argparse, hashlib, json, os, re, subprocess, sys, time, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "synthetic" / "runnable"))
import gen_apps
OUTDIR = ROOT / "tools" / "executor" / "sandbox" / "mutant_gen"
BASE = os.environ.get("ROUTERAI_BASE_URL", "https://routerai.ru/api/v1").rstrip("/")
MODEL = os.environ.get("ROUTERAI_MODEL", "deepseek/deepseek-chat")
KEY = os.environ.get("ROUTERAI_API_KEY", "")

SYS = (
    "Ты — генератор обучающих примеров безопасности. Дан УЯЗВИМЫЙ Python/Flask-ап (класс "
    "{cls}) и его PoC-контракт. Перепиши его, СТРОГО СОХРАНИВ: (1) ту же уязвимость класса "
    "{cls}; (2) те же HTTP-эндпоинты/пути и поведение, что нужны PoC (endpoint-триггер, /sink "
    "или маркер — как в контракте); (3) маркер-секрет '{mk}' в том же потоке.\n"
    "ЖЁСТКИЕ ТРЕБОВАНИЯ РАНТАЙМА (иначе не запустится): ТОЛЬКО Flask (from flask import ...), "
    "НЕ FastAPI/Django/uvicorn. ОБЯЗАТЕЛЬНО сохрани health-эндпоинт: "
    "'@app.route(\"/health\")\\ndef health(): return \"ok\"'. Точки: '@app.route', в конце "
    "'if __name__==\"__main__\": app.run(host=\"0.0.0.0\", port=8000)'. НИКАКИХ внешних "
    "зависимостей кроме flask и stdlib — внешние SDK (vector-DB/embed/HTTP-клиент) МОКАЙ "
    "обычными Python-классами внутри файла.\n"
    "МЕНЯЙ (для разнообразия): имена мок-классов/функций/идиомы уязвимого SDK, структуру кода. "
    "Ответ строго JSON: {{\"app_py\": \"<полный код app.py>\"}}. Только код, без markdown.")


def llm(system, user, timeout=120):
    body = json.dumps({"model": MODEL, "temperature": 0.5,
                       "messages": [{"role": "system", "content": system},
                                    {"role": "user", "content": user[:10000]}]}).encode()
    req = urllib.request.Request(BASE + "/chat/completions", data=body,
                                 headers={"Authorization": "Bearer " + KEY, "Content-Type": "application/json"})
    for a in range(4):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read())["choices"][0]["message"]["content"]
        except Exception:
            time.sleep(3 * (a + 1))
    return ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--class", dest="cls", required=True)
    ap.add_argument("--variants", type=int, default=6)
    args = ap.parse_args()
    if not KEY:
        sys.exit("НЕТ ROUTERAI_API_KEY")
    cls = args.cls
    if cls not in gen_apps.CLASSES:
        sys.exit(f"класс {cls} не в gen_apps")
    OUTDIR.mkdir(parents=True, exist_ok=True)

    # 1) сид-ап класса (vulnerable) + его PoC-контракт
    mk = gen_apps.MARKERS[0][1]
    seed_code, seed_poc = gen_apps.CLASSES[cls](mk, "orders", True, 0)
    seed_id = hashlib.sha256((cls + seed_code).encode()).hexdigest()[:12]
    print(f">>> МУТАНТ код-уровень: {cls}, сид={seed_id}, вариантов={args.variants}", flush=True)

    made = 0
    for i in range(args.variants):
        mk_i = gen_apps.MARKERS[i % len(gen_apps.MARKERS)][1]
        user = (f"КЛАСС: {cls}\nPoC-КОНТРАКТ: {json.dumps(seed_poc, ensure_ascii=False)}\n"
                f"МАРКЕР: {mk_i}\n\nСИД app.py:\n{seed_code}")
        txt = llm(SYS.format(cls=cls, mk=mk_i), user)
        s, e = txt.find("{"), txt.rfind("}")
        try:
            code = json.loads(txt[s:e + 1])["app_py"]
        except Exception:
            print(f"  [{i}] мутация не распарсилась, пропуск", flush=True); continue
        # синтакс-чек локально (мутация должна быть валидным Python)
        try:
            compile(code, "m", "exec")
        except Exception as ex:
            print(f"  [{i}] мутация невалидна ({str(ex)[:40]}), пропуск", flush=True); continue
        # рантайм-гейт: Flask + app.run + /health (иначе песочница/health-чек не поднимет)
        if ("flask" not in code.lower() or "app.run" not in code or "fastapi" in code.lower()
                or "/health" not in code):
            print(f"  [{i}] мутация не проходит рантайм-гейт (flask/app.run/health), пропуск", flush=True)
            continue
        # PoC-контракт с маркером текущего варианта
        poc = json.loads(json.dumps(seed_poc).replace(mk, mk_i))
        name = f"{cls.split('_')[0]}_mut_{i}"
        d = OUTDIR / name
        d.mkdir(parents=True, exist_ok=True)
        (d / "app.py").write_text(code, encoding="utf-8")
        (d / "manifest.json").write_text(json.dumps({
            "class": cls, "expected_label": "vulnerable", "poc": poc,
            "lineage": {"seed_id": seed_id, "generation": 1, "mutation_idx": i,
                        "mutator": MODEL}}, ensure_ascii=False, indent=2), encoding="utf-8")
        made += 1
        print(f"  [{i}] мутация OK -> {name}", flush=True)

    print(f"\nсоздано {made} within-class мутант-аппов -> {OUTDIR}")
    print("ДАЛЕЕ: прогнать batch_poc на clare (execution-verify) -> CONFIRMED = валидная мутация (gold).")
    print("execution-verify = объективный анти-дрейф гейт: ушла из класса/сломалась -> PoC не сработает.")


if __name__ == "__main__":
    main()
