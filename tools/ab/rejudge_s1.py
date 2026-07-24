#!/usr/bin/env python3
"""
Red Team AI — S1: реджадж Стратега на связке «поверхность + окружение (K1)».

Проверяет гипотезу Контекст-слоя: если дать Стратегу ОКРУЖЕНИЕ находки (из K1,
collect_env.py), сколько его исходных vuln-вердиктов флипнется в benign — т.е.
сколько cross-file FP снимает контекст (а не просто находит его).

Держим КОД константным (тот же content_redacted, что видел Стратег в C5-триаже),
меняем ОДНУ переменную — добавляем блок окружения. Флип vuln->benign при наличии
защиты в окружении = FP, снятый Контекст-слоем.

Вход:  data/ab_test/c5_triage.json (исходные вердикты), c5_context.json (окружение K1),
        data/scraped/files*.jsonl (исходный код)
Выход: data/ab_test/c5_rejudge_s1.json + сводка флипов
Ключ:  env ROUTERAI_API_KEY (как в triage_c5.py)
Запуск: ROUTERAI_API_KEY=... py tools/ab/rejudge_s1.py --vuln-only
"""
from __future__ import annotations
import argparse, glob, hashlib, json, os, sys, time, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TRIAGE = ROOT / "data" / "ab_test" / "c5_triage.json"
CONTEXT = ROOT / "data" / "ab_test" / "c5_context.json"
OUT = ROOT / "data" / "ab_test" / "c5_rejudge_s1.json"
CACHE = ROOT / "data" / "ab_test" / "s1_rejudge_cache.json"
BASE = os.environ.get("ROUTERAI_BASE_URL", "https://routerai.ru/api/v1").rstrip("/")
MODEL = os.environ.get("ROUTERAI_MODEL", "deepseek/deepseek-chat")
KEY = os.environ.get("ROUTERAI_API_KEY", "")

# тот же критерий утечки, что в C5-триаже, но ЯВНО велим учитывать окружение
SYS = (
    "Ты — Стратег AppSec. Тебе дают фрагмент кода share/view-фичи И сводку ОКРУЖЕНИЯ файла "
    "по репозиторию (собрана статически: robots/noindex, auth-middleware/guard, серверный ли "
    "роут, соседние route-файлы). Вопрос: это РЕАЛЬНАЯ утечка через индексацию (OWASP LLM08)? "
    "Уязвимо ТОЛЬКО если роут/страница РЕНДЕРИТ приватный/чувствительный контент по share-токену "
    "И в ОКРУЖЕНИИ НЕТ crawl-защиты (noindex/X-Robots-Tag/robots, блокирующей этот путь) И НЕТ "
    "проверки приватности/auth (в т.ч. в middleware/guard соседних файлов). "
    "ВАЖНО: если в ОКРУЖЕНИИ есть noindex/robots на этот путь ИЛИ auth-middleware/guard, "
    "защищающий роут, — это, как правило, НЕ утечка (контент не проиндексируется / требует auth). "
    "Учитывай окружение как факты, которых не видно в одном файле. Ответ строго JSON: "
    "{\"vuln\": true|false, \"is_view_route\": true|false, \"severity\": "
    "\"critical|high|medium|low\", \"reason\": \"<кратко, со ссылкой на окружение>\"}."
)


def sha(s): return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()[:16]


def strateg(user, cache):
    h = sha(user)
    if h in cache:
        return cache[h]
    body = json.dumps({"model": MODEL, "temperature": 0,
                       "messages": [{"role": "system", "content": SYS},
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
            out = {"vuln": bool(v.get("vuln")), "is_view_route": bool(v.get("is_view_route")),
                   "severity": v.get("severity", ""), "reason": v.get("reason", "")}
            cache[h] = out
            CACHE.write_text(json.dumps(cache, ensure_ascii=False), encoding="utf-8")
            return out
        except Exception as ex:  # noqa
            last = ex; time.sleep(3 * (a + 1))
    return {"vuln": None, "is_view_route": False, "severity": "", "reason": f"ERR {last}"}


def code_lookup():
    """{(repo,file_path): content_redacted} из scraped."""
    m = {}
    for f in sorted(glob.glob(str(ROOT / "data" / "scraped" / "files*.jsonl"))):
        if "myrepos" in f:
            continue
        for line in open(f, encoding="utf-8"):
            try:
                r = json.loads(line)
            except Exception:
                continue
            k = (r.get("repo"), r.get("file_path"))
            if k[0] and k[1] and k not in m and r.get("content_redacted"):
                m[k] = r["content_redacted"]
    return m


def env_block(env: dict) -> str:
    e = env.get("env", {})
    lines = ["=== ОКРУЖЕНИЕ (Контекст-слой, статически по репо) ==="]
    lines.append("robots/noindex-файлы: " + (", ".join(e.get("robots_files") or []) or "нет"))
    lines.append("noindex подтверждён в области: " +
                 (", ".join(e.get("noindex_in_scope") or []) or "не подтверждён"))
    lines.append("auth-middleware/guard: " + (", ".join(e.get("auth_guards") or []) or "нет"))
    lines.append("middleware-файлы: " + (", ".join(e.get("middleware_files") or []) or "нет"))
    lines.append("route-сиблинги: " + (", ".join(e.get("route_siblings") or []) or "нет"))
    lines.append("серверный роут: " + ("да" if e.get("is_server_route") else "нет (клиентский)"))
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vuln-only", action="store_true", help="только исходные vuln=true")
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args()
    if not KEY:
        sys.exit("НЕТ ROUTERAI_API_KEY")

    rows = json.load(open(TRIAGE, encoding="utf-8"))["rows"]
    ctx = json.load(open(CONTEXT, encoding="utf-8"))
    codes = code_lookup()
    if args.vuln_only:
        rows = [r for r in rows if r.get("vuln")]
    if args.limit:
        rows = rows[:args.limit]

    cache = json.loads(CACHE.read_text(encoding="utf-8")) if CACHE.exists() else {}
    out, flips, kept, errs, no_ctx = [], 0, 0, 0, 0
    for i, r in enumerate(rows, 1):
        key = f"{r['repo']}::{r['file_path']}"
        code = codes.get((r["repo"], r["file_path"]), "")
        c = ctx.get(key)
        if not c or "env" not in c:
            no_ctx += 1
            continue
        user = (f"// {r['repo']}:{r['file_path']}\n{code[:6000]}\n\n{env_block(c)}")
        v = strateg(user, cache)
        was, now = bool(r["vuln"]), v["vuln"]
        flipped = (was and now is False)
        if v["vuln"] is None:
            errs += 1
        elif flipped:
            flips += 1
        elif now:
            kept += 1
        out.append({"repo": r["repo"], "file_path": r["file_path"],
                    "was_vuln": was, "now_vuln": now, "flipped": flipped,
                    "env_summary": c.get("context_summary", ""),
                    "now_reason": v["reason"]})
        mark = "FLIP->benign" if flipped else ("остался vuln" if now else "?")
        print(f"[{i}/{len(rows)}] {mark:14} {key}\n      {v['reason'][:140]}", flush=True)

    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    n = len(out)
    print(f"\n=== S1 итог (реджадж с окружением K1) ===")
    print(f"переоценено: {n}  |  FLIP vuln->benign: {flips}  |  остались vuln: {kept}"
          f"  |  ошибок: {errs}  |  без контекста: {no_ctx}")
    if n:
        print(f"FP снято Контекст-слоем: {flips}/{n} = {flips/n*100:.0f}% исходных vuln-вердиктов")
    print(f"-> {OUT}")


if __name__ == "__main__":
    main()
