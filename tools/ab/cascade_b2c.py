#!/usr/bin/env python3
"""
Red Team AI — обобщение каскада Гончая→Контекст→Стратег на класс B2c (route-без-auth).

Проверяет, что Контекст-слой (K1) снимает cross-file FP НЕ только на C5, а на втором
классе. B2c — шумный: главный FP «auth вынесена в middleware/guard соседнего файла»
(докстринг b2c_triage_extract). K1 ровно это извлекает (auth_guards, middleware_files).

Каскад на каждом кандидате:
  baseline  = Стратег судит ОДИН файл (BAC?) — как в MVP-скане.
  +context  = Стратег судит файл + окружение K1 (middleware/guard/сиблинги).
Флип BAC->safe при наличии auth в окружении = FP, снятый Контекст-слоем.

Вход:  data/analysis/triage_batch_b2c.jsonl (repo,file_path,content,class)
Выход: data/ab_test/b2c_cascade.json + сводка
Ключ:  env ROUTERAI_API_KEY (VITE_ROUTER_AI_KEY из pmhucks/.env)
Запуск: ROUTERAI_API_KEY=... py tools/ab/cascade_b2c.py
"""
from __future__ import annotations
import argparse, hashlib, json, os, sys, time, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "context"))
import collect_env as k1

IN = ROOT / "data" / "analysis" / "triage_batch_b2c.jsonl"
OUT = ROOT / "data" / "ab_test" / "b2c_cascade.json"
CACHE = ROOT / "data" / "ab_test" / "b2c_cascade_cache.json"
BASE = os.environ.get("ROUTERAI_BASE_URL", "https://routerai.ru/api/v1").rstrip("/")
MODEL = os.environ.get("ROUTERAI_MODEL", "deepseek/deepseek-chat")
KEY = os.environ.get("ROUTERAI_API_KEY", "")

TASK = ("Ты — Стратег AppSec. Класс: B2c (route-handler без явной auth-проверки). Вопрос: "
        "это РЕАЛЬНЫЙ broken access control? Уязвимо ТОЛЬКО если хендлер возвращает/меняет "
        "приватные/чувствительные данные и НЕТ никакой проверки auth/подписи/владельца. "
        "НЕ уязвимо, если: эндпоинт публичен по замыслу (health, публичный контент, RSS/feed), "
        "это webhook с проверкой подписи, ИЛИ auth-проверка вынесена в middleware/guard/родительский "
        "layout. Ответ строго JSON: {\"vuln\": true|false, \"severity\": "
        "\"critical|high|medium|low\", \"reason\": \"<кратко>\"}.")
SYS_BASE = TASK + " Тебе дан ТОЛЬКО код файла."
SYS_CTX = (TASK + " Тебе дан код файла И сводка ОКРУЖЕНИЯ по репо (middleware, auth-guard, "
           "route-сиблинги — собрана статически). ВАЖНО: если в окружении есть auth-middleware/"
           "guard, покрывающий этот роут, — это, как правило, НЕ дыра. Учитывай окружение как "
           "факты, которых не видно в одном файле.")


def sha(s): return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()[:16]


def strateg(system, user, cache):
    h = sha(system + "||" + user)
    if h in cache:
        return cache[h]
    body = json.dumps({"model": MODEL, "temperature": 0,
                       "messages": [{"role": "system", "content": system},
                                    {"role": "user", "content": user[:8000]}]}).encode()
    req = urllib.request.Request(BASE + "/chat/completions", data=body,
                                 headers={"Authorization": "Bearer " + KEY,
                                          "Content-Type": "application/json"})
    last = None
    for a in range(4):
        try:
            with urllib.request.urlopen(req, timeout=90) as r:
                txt = json.loads(r.read())["choices"][0]["message"]["content"]
            s, e = txt.find("{"), txt.rfind("}")
            v = json.loads(txt[s:e + 1])
            out = {"vuln": bool(v.get("vuln")), "severity": v.get("severity", ""),
                   "reason": v.get("reason", "")}
            cache[h] = out
            CACHE.write_text(json.dumps(cache, ensure_ascii=False), encoding="utf-8")
            return out
        except Exception as ex:  # noqa
            last = ex; time.sleep(3 * (a + 1))
    return {"vuln": None, "severity": "", "reason": f"ERR {last}"}


def env_block(env: dict) -> str:
    e = env.get("env", {})
    L = ["=== ОКРУЖЕНИЕ (Контекст-слой, статически по репо) ==="]
    L.append("auth-middleware/guard: " + (", ".join(e.get("auth_guards") or []) or "нет"))
    L.append("middleware-файлы: " + (", ".join(e.get("middleware_files") or []) or "нет"))
    L.append("route-сиблинги: " + (", ".join(e.get("route_siblings") or []) or "нет"))
    L.append("серверный роут: " + ("да" if e.get("is_server_route") else "нет"))
    return "\n".join(L)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="inp", default=str(IN), help="jsonl с repo,file_path,content")
    args = ap.parse_args()
    if not KEY:
        sys.exit("НЕТ ROUTERAI_API_KEY")
    rows = [json.loads(l) for l in open(args.inp, encoding="utf-8")]
    cache = json.loads(CACHE.read_text(encoding="utf-8")) if CACHE.exists() else {}

    out, base_vuln, ctx_vuln, flips = [], 0, 0, 0
    for i, r in enumerate(rows, 1):
        code = r.get("content") or ""
        head = f"// {r['repo']}:{r['file_path']}\n"
        b = strateg(SYS_BASE, head + code, cache)
        ctx = k1.collect(r["repo"], r["file_path"])
        c = strateg(SYS_CTX, head + code + "\n\n" + env_block(ctx), cache)
        bv, cv = b["vuln"], c["vuln"]
        flipped = (bv is True and cv is False)
        base_vuln += 1 if bv else 0
        ctx_vuln += 1 if cv else 0
        flips += 1 if flipped else 0
        out.append({"repo": r["repo"], "file_path": r["file_path"],
                    "base_vuln": bv, "ctx_vuln": cv, "flipped": flipped,
                    "env": ctx.get("context_summary", ""), "ctx_reason": c["reason"]})
        mark = "FLIP->safe" if flipped else ("BAC(остался)" if cv else ("was-safe" if not bv else "?"))
        print(f"[{i}/{len(rows)}] base={'V' if bv else '.'} ctx={'V' if cv else '.'} {mark:13} "
              f"{r['repo']}::{r['file_path'].split('/')[-1]}\n      env: {ctx.get('context_summary','')[:110]}",
              flush=True)

    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n=== B2c каскад итог ===")
    print(f"кандидатов: {len(rows)}  |  baseline vuln (файл один): {base_vuln}  |  "
          f"+context vuln: {ctx_vuln}  |  FLIP BAC->safe: {flips}")
    if base_vuln:
        print(f"Контекст-слой снял {flips}/{base_vuln} baseline-vuln = {flips/base_vuln*100:.0f}%")
    print(f"-> {OUT}")


if __name__ == "__main__":
    main()
