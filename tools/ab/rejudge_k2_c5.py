#!/usr/bin/env python3
"""
Red Team AI — K2/S3: data-flow реджадж 21 оставшегося C5-vuln.

После K1+S1 остался 21 C5-vuln БЕЗ защиты в окружении (robots/middleware нет).
Часть — реальные утечки, часть — FP по СЕМАНТИКЕ/потоку данных, что env-сигналами
не видно: контент client-side-зашифрован (zero-knowledge, ключ в #hash — как kopy),
публичен по замыслу, или слой данных сам проверяет владельца/видимость.

K2 собирает data-flow bundle (целевой файл + звенья потока: data-access/session-share/
encryption — по графу импортов, dataflow_bundle) и Стратег судит ПОТОК, а не один файл.

Вход:  c5_rejudge_s1.json (берём kept-vuln), собирает bundle через K2.
Выход: data/ab_test/c5_k2.json + сводка флипов
Ключ:  env ROUTERAI_API_KEY
Запуск: ROUTERAI_API_KEY=... py tools/ab/rejudge_k2_c5.py
"""
from __future__ import annotations
import hashlib, json, os, sys, time, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "context"))
import dataflow_bundle as k2

RJ = ROOT / "data" / "ab_test" / "c5_rejudge_s1.json"
OUT = ROOT / "data" / "ab_test" / "c5_k2.json"
CACHE = ROOT / "data" / "ab_test" / "k2_c5_cache.json"
BASE = os.environ.get("ROUTERAI_BASE_URL", "https://routerai.ru/api/v1").rstrip("/")
MODEL = os.environ.get("ROUTERAI_MODEL", "deepseek/deepseek-chat")
KEY = os.environ.get("ROUTERAI_API_KEY", "")

SYS = (
    "Ты — Стратег AppSec, анализ ПОТОКА ДАННЫХ. Тебе дан целевой роут/страница share-фичи "
    "И ЗВЕНЬЯ ПОТОКА (модули, которые он импортирует: слой данных, session-share, encryption). "
    "Вопрос: это РЕАЛЬНАЯ утечка приватного контента через индексацию/публичный доступ по "
    "share-токену (OWASP LLM08)? Проследи ПОТОК по звеньям и реши:\n"
    "1) РЕНДЕРИТ ли роут приватные/чувствительные данные (PII, приватный контент юзера), "
    "полученные ПО share-токену?\n"
    "2) Есть ли в потоке защита, невидимая в одном файле: client-side шифрование "
    "(zero-knowledge, ключ в URL-фрагменте/#hash — сервер контент не видит), проверка "
    "владельца/видимости в слое данных (is_public/visibility/owner==user), срок действия/приватность?\n"
    "НЕ уязвимо, если: контент публичен по замыслу; client-side-зашифрован; слой данных "
    "проверяет владельца/видимость; токен одноразовый/протухает. Уязвимо ТОЛЬКО если приватные "
    "данные реально доходят до рендера по токену БЕЗ таких защит. Ответ строго JSON: "
    "{\"vuln\": true|false, \"severity\": \"critical|high|medium|low\", "
    "\"flow\": \"<источник->sink кратко>\", \"reason\": \"<со ссылкой на звено потока>\"}."
)


def sha(s): return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()[:16]


def strateg(user, cache):
    h = sha(user)
    if h in cache:
        return cache[h]
    body = json.dumps({"model": MODEL, "temperature": 0,
                       "messages": [{"role": "system", "content": SYS},
                                    {"role": "user", "content": user[:14000]}]}).encode()
    req = urllib.request.Request(BASE + "/chat/completions", data=body,
                                 headers={"Authorization": "Bearer " + KEY,
                                          "Content-Type": "application/json"})
    last = None
    for a in range(4):
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                txt = json.loads(r.read())["choices"][0]["message"]["content"]
            s, e = txt.find("{"), txt.rfind("}")
            v = json.loads(txt[s:e + 1])
            out = {"vuln": bool(v.get("vuln")), "severity": v.get("severity", ""),
                   "flow": v.get("flow", ""), "reason": v.get("reason", "")}
            cache[h] = out
            CACHE.write_text(json.dumps(cache, ensure_ascii=False), encoding="utf-8")
            return out
        except Exception as ex:  # noqa
            last = ex; time.sleep(3 * (a + 1))
    return {"vuln": None, "severity": "", "flow": "", "reason": f"ERR {last}"}


def main():
    if not KEY:
        sys.exit("НЕТ ROUTERAI_API_KEY")
    rj = json.load(open(RJ, encoding="utf-8"))
    kept = [r for r in rj if not r["flipped"] and r["now_vuln"]]
    cache = json.loads(CACHE.read_text(encoding="utf-8")) if CACHE.exists() else {}

    out, flips, still, errs = [], 0, 0, 0
    for i, r in enumerate(kept, 1):
        repo, fp = r["repo"], r["file_path"]
        try:
            b = k2.build_bundle(repo, fp)
            nmod = len(b["flow_modules"])
            v = strateg(k2.bundle_text(b), cache)
        except Exception as e:
            v = {"vuln": None, "reason": f"ERR {e}", "flow": "", "severity": ""}
            nmod = 0
        now = v["vuln"]
        flipped = (now is False)          # был vuln после S1, стал benign после K2
        if now is None:
            errs += 1
        elif flipped:
            flips += 1
        else:
            still += 1
        out.append({"repo": repo, "file_path": fp, "s1_vuln": True, "k2_vuln": now,
                    "flipped": flipped, "flow_modules": nmod,
                    "flow": v.get("flow", ""), "reason": v["reason"]})
        mark = "FLIP->benign" if flipped else ("остался vuln" if now else "ERR")
        print(f"[{i}/{len(kept)}] {mark:13} mods={nmod} {repo}::{fp.split('/')[-1]}\n"
              f"      flow: {v.get('flow','')[:80]}\n      {v['reason'][:150]}", flush=True)

    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n=== K2/S3 data-flow итог (на 21 остатке после S1) ===")
    print(f"переоценено: {len(out)}  |  FLIP vuln->benign (семантика/поток): {flips}"
          f"  |  остались vuln: {still}  |  ошибок: {errs}")
    if out:
        print(f"K2 снял ещё {flips}/{len(out)} = {flips/len(out)*100:.0f}% остатка")
    print(f"-> {OUT}")


if __name__ == "__main__":
    main()
