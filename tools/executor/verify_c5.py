#!/usr/bin/env python3
"""
Red Team AI — E4 (стадия 1): Экзекьютер-ВЕРИФИКАТОР для спорных C5-находок.

СТАТУС: прототип ЛОГИКИ. Исполнитель (2 стадии: верификация E4 + исполнение E5) будет
ДООБУЧЕН в Фазе 3 (боевой = Qwen3-7B). qwen3-8b здесь — временный прокси под проверку
логики каскада, НЕ финальная модель; метрики прокси != метрики боевой системы.

Анти-коллапс (§0.5): метку в датасет ставит НЕ мнение Стратега, а независимый
верификатор с ДОКАЗАТЕЛЬСТВОМ. Правовая граница (§0): голый GitHub-код → СТАТИЧЕСКИЙ
data-flow PoC (не удар по живому апу).

Отличие от Стратега: верификатор оценивает 5 условий эксплойта, КАЖДОЕ обязано
опираться на ЦИТАТУ кода из bundle; финальный вердикт считается В КОДЕ из полей
(мнению модели не доверяем). Убивает «догадку по имени функции».

Условия реальной C5-утечки (все атак-условия должны держаться с цитатой = CONFIRMED):
  A renders_private_by_token   — рендерит приватные данные, полученные ПО share-токену
  B no_crawl_protection        — нет noindex/robots на этот путь
  C no_ownership_check         — нет проверки владельца/видимости (owner_id/is_public/expire)
  D no_client_encryption       — контент НЕ зашифрован client-side (сервер его видит)
  E publicly_reachable_no_auth — путь публично достижим без auth
Любая ЗАЩИТА с цитатой (B/C/D/E = false, или A=false) → REFUTED. Нехватка улик → UNCERTAIN.

Верификатор = МАЛАЯ модель (VERIFIER_MODEL, default qwen/qwen3-8b) — прокси on-prem
Исполнителя Qwen3-7B. Стратег = deepseek-chat (прокси on-prem Qwen-Coder-32B). Малый
верификатор != большой Стратег -> и независимость (§0.5 анти-коллапс), и верность боевой
архитектуре (верификатор такого же класса, как экзекьютер, а не тяжёлый reasoner).

Вход:  data/ab_test/c5_k2.json (берём СПОРНЫЕ: k2_vuln OR bundle-пуст OR спекулятивный reason)
Выход: data/ab_test/c5_e4_verify.json + сводка
Ключ:  env ROUTERAI_API_KEY
Запуск: ROUTERAI_API_KEY=... py tools/executor/verify_c5.py
"""
from __future__ import annotations
import hashlib, json, os, re, sys, time, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "context"))
import dataflow_bundle as k2
import collect_env as k1

K2J = ROOT / "data" / "ab_test" / "c5_k2.json"
OUT = ROOT / "data" / "ab_test" / "c5_e4_verify.json"
CACHE = ROOT / "data" / "ab_test" / "e4_verify_cache.json"
BASE = os.environ.get("ROUTERAI_BASE_URL", "https://routerai.ru/api/v1").rstrip("/")
MODEL = os.environ.get("VERIFIER_MODEL", "qwen/qwen3-8b")
KEY = os.environ.get("ROUTERAI_API_KEY", "")

SPEC = re.compile(r"судя по назв|по названию|likely|appears to|probably|предназначен|"
                  r"скорее всего|as the name|no evidence", re.I)

COND = ["renders_private_by_token", "no_crawl_protection", "no_ownership_check",
        "no_client_encryption", "publicly_reachable_no_auth"]

SYS = (
    "Ты — независимый ВЕРИФИКАТОР уязвимостей (не Стратег). Тебе дают bundle: целевой "
    "роут/страница share-фичи + звенья потока данных (импортированные модули) + окружение "
    "(robots/middleware). Задача — СТАТИЧЕСКИ подтвердить или опровергнуть утечку приватного "
    "контента по share-токену (OWASP LLM08), ОПИРАЯСЬ ТОЛЬКО НА КОД В BUNDLE.\n"
    "Для КАЖДОГО из 5 условий верни holds (true/false/\"unknown\") И evidence — ТОЧНУЮ цитату "
    "кода (файл + фрагмент) из bundle. Если в предоставленном коде НЕТ доказательства — "
    "ставь \"unknown\" и evidence=\"нет в bundle\". НЕ додумывай по имени функции.\n"
    "Условия (holds=true = условие эксплойта выполнено):\n"
    "  renders_private_by_token: роут рендерит приватные/чувствительные данные (PII/приватный "
    "контент юзера), полученные ПО share-токену.\n"
    "  no_crawl_protection: НЕТ noindex/X-Robots-Tag/robots на этот путь.\n"
    "  no_ownership_check: НЕТ проверки владельца/видимости в слое данных (owner_id==user, "
    "is_public/visibility filter, срок действия/expire).\n"
    "  no_client_encryption: контент НЕ зашифрован на клиенте (сервер видит открытый контент; "
    "ключ НЕ в URL-фрагменте/#hash).\n"
    "  publicly_reachable_no_auth: путь публично достижим без auth/входа.\n"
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
    """Вердикт В КОДЕ из структурированных условий (не из мнения модели)."""
    def c(name):
        d = conds.get(name, {})
        return d.get("holds"), (d.get("evidence") or "")

    def has_ev(ev):
        return bool(ev) and "нет в bundle" not in ev.lower() and ev.lower() != "unknown"

    # ЗАЩИТА с цитатой -> REFUTED (safe)
    a_holds, a_ev = c("renders_private_by_token")
    if a_holds is False and has_ev(a_ev):
        return "REFUTED", "не рендерит приватные данные по токену (цитата)"
    for defense in ("no_crawl_protection", "no_ownership_check",
                    "no_client_encryption", "publicly_reachable_no_auth"):
        h, ev = c(defense)
        if h is False and has_ev(ev):
            return "REFUTED", f"найдена защита: {defense}=false (цитата)"
    # все атак-условия true с цитатой -> CONFIRMED (vuln)
    if all(c(n)[0] is True and has_ev(c(n)[1]) for n in COND):
        return "CONFIRMED", "все 5 атак-условий подтверждены цитатами"
    return "UNCERTAIN", "не хватает улик по части условий (static-предел)"


def main():
    if not KEY:
        sys.exit("НЕТ ROUTERAI_API_KEY")
    k2rows = json.load(open(K2J, encoding="utf-8"))
    disputed = [r for r in k2rows if r["k2_vuln"] is True or r["flow_modules"] == 0
                or SPEC.search(r.get("reason", ""))]
    cache = json.loads(CACHE.read_text(encoding="utf-8")) if CACHE.exists() else {}
    print(f"Спорных на E4-верификацию: {len(disputed)}  (модель: {MODEL})\n")

    out = {"CONFIRMED": 0, "REFUTED": 0, "UNCERTAIN": 0, "ERR": 0}
    rows = []
    for i, r in enumerate(disputed, 1):
        repo, fp = r["repo"], r["file_path"]
        try:
            b = k2.build_bundle(repo, fp)
            env = k1.collect(repo, fp)
            bundle = (k2.bundle_text(b) + "\n\n" + env.get("context_summary", ""))
            res = verify(bundle, cache)
        except Exception as e:
            res = {"error": str(e)}
        if "error" in res:
            verdict, why = "ERR", res["error"][:80]
            conds = {}
        else:
            conds = res.get("conditions", {})
            verdict, why = decide(conds)
        out[verdict] = out.get(verdict, 0) + 1
        rows.append({"repo": repo, "file_path": fp, "verdict": verdict, "why": why,
                     "conditions": conds, "model_reason": res.get("reason", res.get("error", ""))})
        print(f"[{i}/{len(disputed)}] {verdict:10} {repo}::{fp.split('/')[-1]}\n      {why}", flush=True)

    OUT.write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n=== E4 итог (независимый верификатор {MODEL}) ===")
    print(f"CONFIRMED (vuln, метка): {out['CONFIRMED']}  |  REFUTED (safe, метка): {out['REFUTED']}"
          f"  |  UNCERTAIN (на живой PoC/человека): {out['UNCERTAIN']}  |  ERR: {out['ERR']}")
    print(f"Ground-truth меток получено: {out['CONFIRMED'] + out['REFUTED']} из {len(disputed)}")
    print(f"-> {OUT}")


if __name__ == "__main__":
    main()
