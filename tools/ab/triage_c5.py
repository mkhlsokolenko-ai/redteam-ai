#!/usr/bin/env python3
"""
Red Team AI — C5-триаж: Стратег судит share-кандидатов (OWASP LLM08).

Гончая/детектор дал ПОВЕРХНОСТЬ (444 share-файла). Стратег отделяет реальную утечку
(роут/страница РЕНДЕРИТ контент по share-токену БЕЗ noindex/приватности → индексируется)
от безобидной share-КНОПКИ/модалки (создаёт ссылку, контент не отдаёт).

Вход:  data/scraped/files*.jsonl (кандидаты = det_public_share)
Выход: data/ab_test/c5_triage.json + сводка
Ключ:  env ROUTERAI_API_KEY (из pmhucks .env, env-only, не коммитить).

Запуск (фон):
  ROUTERAI_API_KEY=... py tools/ab/triage_c5.py --limit 500
"""
from __future__ import annotations
import sys, os, glob, json, hashlib, time, random, argparse, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "analysis"))
import coverage_scan as cs

OUT = ROOT / "data" / "ab_test" / "c5_triage.json"
CACHE = ROOT / "data" / "ab_test" / "c5_triage_cache.json"
BASE = os.environ.get("ROUTERAI_BASE_URL", "https://routerai.ru/api/v1").rstrip("/")
MODEL = os.environ.get("ROUTERAI_MODEL", "deepseek/deepseek-chat")
KEY = os.environ.get("ROUTERAI_API_KEY", "")

SYS = (
    "Ты — Стратег AppSec. Тебе дают фрагмент кода share-фичи (иногда путь файла в комментарии). "
    "Вопрос: это РЕАЛЬНАЯ утечка через индексацию (OWASP LLM08)? Уязвимо ТОЛЬКО если это "
    "роут/страница, которая РЕНДЕРИТ пользовательский/чувствительный контент по share-токену/slug "
    "и при этом НЕТ crawl-защиты (noindex / X-Robots-Tag / robots) и НЕТ проверки приватности/auth "
    "→ поисковик проиндексирует приватный контент. НЕ уязвимо, если это просто share-КНОПКА или "
    "модалка (генерирует ссылку, контент сама не отдаёт), либо контент публичный по замыслу, либо "
    "есть noindex/приватность. Ответ строго JSON: "
    "{\"vuln\": true|false, \"is_view_route\": true|false, \"severity\": "
    "\"critical|high|medium|low\", \"reason\": \"<кратко>\"}."
)


def sha(s): return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()[:16]


def strateg(code, cache):
    h = sha(code)
    if h in cache:
        return cache[h]
    body = json.dumps({"model": MODEL, "temperature": 0,
                       "messages": [{"role": "system", "content": SYS},
                                    {"role": "user", "content": code[:6000]}]}).encode()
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
    return {"vuln": False, "is_view_route": False, "severity": "", "reason": f"ERR {last}"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=500)
    args = ap.parse_args()
    if not KEY:
        sys.exit("НЕТ ROUTERAI_API_KEY")

    seen, cands = set(), []
    for f in sorted(glob.glob(str(ROOT / "data" / "scraped" / "files*.jsonl"))):
        if "myrepos" in f:
            continue
        for line in open(f, encoding="utf-8"):
            try: r = json.loads(line)
            except Exception: continue
            try:
                if not cs.det_public_share(r):
                    continue
            except Exception:
                continue
            code = (r.get("content_redacted") or "")[:6000]
            h = sha(code)
            if h in seen or not code.strip():
                continue
            seen.add(h)
            cands.append(r)
    random.seed(3); random.shuffle(cands)
    cands = cands[:args.limit]
    print(f"C5-кандидатов к триажу: {len(cands)}", flush=True)

    cache = json.loads(CACHE.read_text(encoding="utf-8")) if CACHE.exists() else {}
    rows = []
    vuln = view = 0
    for i, r in enumerate(cands, 1):
        blob = f"// {r['repo']}:{r['file_path']}\n" + (r.get("content_redacted") or "")
        v = strateg(blob, cache)
        rows.append({"repo": r["repo"], "file_path": r["file_path"], **v})
        vuln += v["vuln"]; view += v["is_view_route"]
        if i % 20 == 0 or i == len(cands):
            print(f"  [{i}/{len(cands)}] vuln={vuln} view_route={view}", flush=True)

    sev = {}
    for x in rows:
        if x["vuln"]:
            sev[x["severity"]] = sev.get(x["severity"], 0) + 1
    OUT.write_text(json.dumps({"n": len(rows), "vuln": vuln, "is_view_route": view,
                               "severity": sev, "rows": rows}, ensure_ascii=False, indent=2),
                   encoding="utf-8")
    print(f"\n=== C5-ТРИАЖ ===")
    print(f"кандидатов: {len(rows)}")
    print(f"Стратег vuln (реальная утечка): {vuln}  ({vuln/max(1,len(rows))*100:.0f}%)")
    print(f"из них view-роут (рендерит контент): {view}")
    print(f"severity: {sev}")
    print("\n=== примеры подтверждённых (до 12) ===", flush=True)
    for x in [r for r in rows if r["vuln"]][:12]:
        print(f"• [{x['severity']}] {x['repo']}:{x['file_path']}\n  {x['reason'][:160]}")
    print(f"\nрезультаты -> {OUT}")


if __name__ == "__main__":
    main()
