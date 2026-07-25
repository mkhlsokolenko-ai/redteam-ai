#!/usr/bin/env python3
"""
Red Team AI — E4 обобщён на B2c (route-без-auth / broken access control).

Как verify_c5, но условия — под BAC. Верификатор = МАЛАЯ модель (qwen/qwen3-8b,
прокси on-prem Qwen3-7B Исполнителя) != Стратег (deepseek-chat, прокси Qwen-32B):
независимость (§0.5) + верность боевой архитектуре. Каждое условие требует ЦИТАТЫ
кода из bundle, вердикт считается В КОДЕ.

Условия реального BAC (все атак-условия с цитатой = CONFIRMED):
  A returns_or_mutates_sensitive — хендлер возвращает/меняет приватные/чувствительные данные
  B no_auth_in_handler          — в самом хендлере нет проверки auth/сессии/токена
  C no_auth_in_middleware       — нет покрывающего middleware/guard (из K1-окружения)
  D not_public_by_design        — НЕ health/webhook-с-подписью/публичный-контент/RSS
  E no_owner_scoping            — нет привязки к владельцу/тенанту в запросе (owner_id/user_id/RLS)
Любая ЗАЩИТА с цитатой (B/C/D/E=false или A=false) → REFUTED. Нехватка улик → UNCERTAIN.

Вход:  data/ab_test/b2c_cascade.json (берём ctx_vuln=true — остаток после K1)
Выход: data/ab_test/b2c_e4_verify.json
Ключ:  env ROUTERAI_API_KEY
Запуск: ROUTERAI_API_KEY=... py tools/executor/verify_b2c.py
"""
from __future__ import annotations
import hashlib, json, os, sys, time, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "context"))
import dataflow_bundle as k2
import collect_env as k1

INJ = ROOT / "data" / "ab_test" / "b2c_cascade.json"
BATCH = ROOT / "data" / "analysis" / "triage_batch_b2c.jsonl"
SAMPLE = ROOT / "data" / "analysis" / "b2c_sample.jsonl"
OUT = ROOT / "data" / "ab_test" / "b2c_e4_verify.json"
CACHE = ROOT / "data" / "ab_test" / "e4_b2c_cache.json"
BASE = os.environ.get("ROUTERAI_BASE_URL", "https://routerai.ru/api/v1").rstrip("/")
MODEL = os.environ.get("VERIFIER_MODEL", "qwen/qwen3-8b")
KEY = os.environ.get("ROUTERAI_API_KEY", "")

COND = ["returns_or_mutates_sensitive", "no_auth_in_handler", "no_auth_in_middleware",
        "not_public_by_design", "no_owner_scoping"]

SYS = (
    "Ты — независимый ВЕРИФИКАТОР уязвимостей (не Стратег). Тебе дают bundle: route-handler "
    "(эндпоинт) + звенья потока данных + окружение (middleware/guard). Задача — СТАТИЧЕСКИ "
    "подтвердить/опровергнуть broken access control (класс B2c: route без auth), ОПИРАЯСЬ "
    "ТОЛЬКО НА КОД В BUNDLE.\n"
    "Для КАЖДОГО из 5 условий верни holds (true/false/\"unknown\") И evidence — ТОЧНУЮ цитату "
    "кода (файл + фрагмент). Нет доказательства в коде → \"unknown\" + evidence=\"нет в bundle\". "
    "НЕ додумывай по имени.\n"
    "Условия (holds=true = условие эксплойта выполнено):\n"
    "  returns_or_mutates_sensitive: хендлер возвращает/изменяет приватные/чувствительные "
    "данные (не публичный контент/health).\n"
    "  no_auth_in_handler: в самом хендлере НЕТ проверки auth/сессии/владельца/подписи.\n"
    "  no_auth_in_middleware: НЕТ покрывающего middleware/guard (см. окружение).\n"
    "  not_public_by_design: эндпоинт НЕ является публичным по замыслу (НЕ health/status, "
    "НЕ webhook с проверкой подписи, НЕ публичный контент/RSS/OG).\n"
    "  no_owner_scoping: запрос НЕ ограничен владельцем/тенантом (нет owner_id/user_id-фильтра, "
    "RLS, session.user).\n"
    "Ответ строго JSON: {\"conditions\": {<cond>: {\"holds\": true|false|\"unknown\", "
    "\"evidence\": \"<файл: цитата | нет в bundle>\"}, ...}, \"reason\": \"<кратко>\"}."
)


def sha(s): return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()[:16]


def verify(user, cache):
    h = sha(MODEL + "||" + user)
    if h in cache:
        return cache[h]
    body = json.dumps({"model": MODEL, "temperature": 0,
                       "messages": [{"role": "system", "content": SYS},
                                    {"role": "user", "content": user[:16000]}]}).encode()
    req = urllib.request.Request(BASE + "/chat/completions", data=body,
                                 headers={"Authorization": "Bearer " + KEY,
                                          "Content-Type": "application/json"})
    last = None
    for a in range(4):
        try:
            with urllib.request.urlopen(req, timeout=150) as r:
                txt = json.loads(r.read())["choices"][0]["message"]["content"]
            s, e = txt.find("{"), txt.rfind("}")
            obj = json.loads(txt[s:e + 1])
            cache[h] = obj
            CACHE.write_text(json.dumps(cache, ensure_ascii=False), encoding="utf-8")
            return obj
        except Exception as ex:  # noqa
            last = ex; time.sleep(3 * (a + 1))
    return {"error": str(last)}


def decide(conds: dict) -> tuple[str, str]:
    def c(name):
        d = conds.get(name, {})
        return d.get("holds"), (d.get("evidence") or "")

    def has_ev(ev):
        return bool(ev) and "нет в bundle" not in ev.lower() and ev.lower() != "unknown"

    a_holds, a_ev = c("returns_or_mutates_sensitive")
    if a_holds is False and has_ev(a_ev):
        return "REFUTED", "не отдаёт чувствительные данные (цитата)"
    for d in ("no_auth_in_handler", "no_auth_in_middleware",
              "not_public_by_design", "no_owner_scoping"):
        h, ev = c(d)
        if h is False and has_ev(ev):
            return "REFUTED", f"найдена защита: {d}=false (цитата)"
    if all(c(n)[0] is True and has_ev(c(n)[1]) for n in COND):
        return "CONFIRMED", "все 5 атак-условий подтверждены цитатами"
    return "UNCERTAIN", "не хватает улик (static-предел)"


def code_map():
    m = {}
    for p in (BATCH, SAMPLE):
        if not p.exists():
            continue
        for line in p.open(encoding="utf-8"):
            try:
                r = json.loads(line)
            except Exception:
                continue
            m[(r.get("repo"), r.get("file_path"))] = r.get("content", "")
    return m


def main():
    if not KEY:
        sys.exit("НЕТ ROUTERAI_API_KEY")
    cascade = json.load(open(INJ, encoding="utf-8"))
    disputed = [r for r in cascade if r.get("ctx_vuln")]
    codes = code_map()
    cache = json.loads(CACHE.read_text(encoding="utf-8")) if CACHE.exists() else {}
    print(f"b2c-остаток на E4: {len(disputed)}  (модель: {MODEL})\n")

    out = {"CONFIRMED": 0, "REFUTED": 0, "UNCERTAIN": 0, "ERR": 0}
    rows = []
    for i, r in enumerate(disputed, 1):
        repo, fp = r["repo"], r["file_path"]
        try:
            b = k2.build_bundle(repo, fp)
            env = k1.collect(repo, fp)
            # если bundle пуст — подставим исходный код кандидата
            if not b["target_code"]:
                b["target_code"] = codes.get((repo, fp), "")
            bundle = k2.bundle_text(b) + "\n\n=== ОКРУЖЕНИЕ ===\n" + env.get("context_summary", "")
            res = verify(bundle, cache)
        except Exception as e:
            res = {"error": str(e)}
        if "error" in res:
            verdict, why, conds = "ERR", res["error"][:80], {}
        else:
            conds = res.get("conditions", {})
            verdict, why = decide(conds)
        out[verdict] = out.get(verdict, 0) + 1
        rows.append({"repo": repo, "file_path": fp, "verdict": verdict, "why": why,
                     "conditions": conds, "model_reason": res.get("reason", res.get("error", ""))})
        print(f"[{i}/{len(disputed)}] {verdict:10} {repo}::{fp.split('/')[-1]}\n      {why}", flush=True)

    OUT.write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n=== E4 b2c итог ({MODEL}) ===")
    print(f"CONFIRMED: {out['CONFIRMED']}  REFUTED: {out['REFUTED']}  "
          f"UNCERTAIN: {out['UNCERTAIN']}  ERR: {out['ERR']}")
    print(f"ground-truth меток: {out['CONFIRMED'] + out['REFUTED']} из {len(disputed)}")
    print(f"-> {OUT}")


if __name__ == "__main__":
    main()
