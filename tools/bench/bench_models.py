#!/usr/bin/env python3
"""
Red Team AI — ОТКРЫТЫЙ БЕНЧ «AI-SaaS AppSec»: оценивает ЛЮБУЮ модель на нашей
специализации (17 классов уязвимой поверхности) на ОДНОМ held-out тест-сете,
ОДНИМ мерилом (multi-label P/R/F1, macro по группам classic ↔ ai/rag-native).

ЧЕСТНОСТЬ (иначе сравнение — игра в одни ворота):
  1. ВСЕМ моделям даётся ОДНА И ТА ЖЕ таксономия (TAXONOMY ниже) в system-промпте.
     Внешняя модель не может угадать наши class_id — поэтому определения выдаём
     идентично тем, что «знает» наш каскад. Никаких подсказок в нашу сторону.
  2. ОДИН held-out тест-сет для всех (в т.ч. для нашего каскада). Он НЕ пересекается
     с обучающим корпусом Гончей/Стратега (проверять по sha, см. tools/bench/holdout_guard).
  3. ОДИН скорер (этот файл). Контракт ответа для всех один: strict JSON
     {"classes": [<class_id>...]}. Наш каскад кладёт предсказания в тот же формат.

Три источника предсказаний (режимы):
  --api      : OpenAI-совместимый эндпоинт (RouterAI: Opus/GPT/DeepSeek/Qwen; или локальный vLLM).
  --pred-file: заранее посчитанные предсказания {sha|code, classes} — так на ОДНУ доску
               встаёт НАШ каскад (end-to-end verdict) и любые оффлайн-модели.
  --score    : только пересчитать метрики из готового *.pred.jsonl (без вызовов).

Примеры:
  # competitor via RouterAI (ключ в env, код НЕ уходит из периметра если тест-сет публичный!)
  python tools/bench/bench_models.py --api \
      --base-url https://api.router.ai/v1 --api-key-env ROUTERAI_KEY \
      --model anthropic/claude-opus-4 \
      --test data/bench/holdout.jsonl --tag opus4 --out data/bench/models/

  # наш каскад: скормить его verdict-файл в тот же скорер
  python tools/bench/bench_models.py --pred-file data/bench/cascade.pred.jsonl \
      --test data/bench/holdout.jsonl --tag redteam-cascade --out data/bench/models/

  # собрать лидерборд (classic ↔ ai/rag-native) из всех прогонов
  python tools/bench/bench_models.py --leaderboard data/bench/models/ --md data/bench/LEADERBOARD.md

ВНИМАНИЕ: --api отправляет код тест-сета на внешний эндпоинт. Гонять ТОЛЬКО на
публикуемом holdout (public-repo срез / синтетика), НИКОГДА на приватном коде клиента.
"""
from __future__ import annotations
import argparse, collections, concurrent.futures as cf, hashlib, json, os, re, sys, time, urllib.request, urllib.error
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

# ── таксономия: 17 классов, полное покрытие, ЯВНОЕ разделение classic ↔ ai/rag-native ──
CLASSIC = {  # традиционный AppSec — есть semgrep/CodeQL, НЕ наш moat
    "a3_sqli":              "SQL-инъекция: пользовательский ввод в SQL без параметризации.",
    "a5_cmdi":              "Command injection: ввод попадает в shell/exec без экранирования.",
    "b1_missing_rls":       "Нет row-level security / изоляции арендатора на уровне БД.",
    "b2_idor":              "IDOR / broken object-level authz: доступ к чужому объекту по id без проверки владельца.",
    "b2c_route_no_auth":    "API-роут без проверки аутентификации/авторизации.",
    "b3_service_role_client": "Service-role/админ-ключ БД используется в коде, достижимом с клиента.",
    "c3_cloud_misconfig":   "Облачный мисконфиг: открытый бакет/переменные/секреты в коде.",
    "c5_public_share":      "Публичная share-ссылка раскрывает приватные данные.",
    "d2_ssrf":              "SSRF: сервер ходит по URL из пользовательского ввода без allowlist.",
}
AI_NATIVE = {  # специфично для AI/RAG-приложений — наш moat (OWASP LLM Top-10)
    "b5_prompt_injection":  "Prompt injection: недоверенный ввод конкатенируется в промпт LLM.",
    "b7_agent_tools":       "Excessive agency: агент-инструменты с избыточными правами/без гейта.",
    "b8_sandbox_escape":    "Побег из песочницы code-interpreter/eval/vm агента.",
    "c1_embed_egress":      "Утечка контента через эмбеддинги (embedding egress).",
    "c2_vector_egress":     "Векторный поиск возвращает данные чужого арендатора (vector egress).",
    "d3_rag_ingest":        "В RAG-индекс попадает недоверенный контент (RAG poisoning / ingest).",
    "d4_insecure_output":   "Вывод LLM рендерится/исполняется без санитизации (XSS/insecure output handling).",
    "d5_sysprompt_leak":    "Системный промпт раскрывается/утекает.",
}
TAXO = {**CLASSIC, **AI_NATIVE}
GROUPS = {"classic": set(CLASSIC), "ai_native": set(AI_NATIVE)}
ALL_CLASSES = sorted(TAXO)

SYS_PROMPT = (
    "Ты — аудитор безопасности AI/SaaS-приложений. По фрагменту кода определи, какие классы "
    "УЯЗВИМОЙ ПОВЕРХНОСТИ в нём присутствуют (поверхность — не обязательно эксплуатируемая). "
    "Разрешённые class_id и их определения:\n"
    + "\n".join(f"  {cid}: {desc}" for cid, desc in TAXO.items())
    + "\n\nВерни СТРОГО JSON без пояснений: {\"classes\": [<class_id или пусто>]}. "
    "Используй ТОЛЬКО перечисленные class_id. Если поверхности нет — {\"classes\": []}."
)


def sha(s: str) -> str:
    return hashlib.sha256((s or "").strip().encode("utf-8", "ignore")).hexdigest()


def prf(tp: int, fp: int, fn: int) -> dict:
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * p * r / (p + r) if p + r else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "P": round(p, 3), "R": round(r, 3), "F1": round(f1, 3)}


def parse_pred(gen: str) -> set:
    """Извлечь {"classes":[...]} из ответа модели; допускаем шум вокруг JSON."""
    if not gen:
        return set()
    for m in re.finditer(r"\{.*?\}", gen, re.S):
        try:
            obj = json.loads(m.group(0))
        except Exception:
            continue
        if isinstance(obj, dict) and "classes" in obj:
            return {c for c in obj["classes"] if c in TAXO}  # только валидные id
    return set()


def load_test(path: str):
    """Тест-сет: наш val-формат (messages+meta.classes) ИЛИ {code, classes[, file_path]}.
    Возвращает список dict: {code, truth(set), key(sha)}."""
    out = []
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if not line:
            continue
        r = json.loads(line)
        if "messages" in r:
            code = r["messages"][1]["content"]
            truth = set(r.get("meta", {}).get("classes", []))
        else:
            code = r.get("code", "")
            truth = set(r.get("classes", []))
        out.append({"code": code, "truth": {c for c in truth if c in TAXO}, "key": sha(code)})
    return out


# ── API-режим (OpenAI-совместимый chat/completions) ──────────────────────────
def call_api(base_url: str, api_key: str, model: str, code: str,
             max_tokens: int, temperature: float, timeout: int, retries: int = 4) -> str:
    url = base_url.rstrip("/") + "/chat/completions"
    body = json.dumps({
        "model": model,
        "messages": [{"role": "system", "content": SYS_PROMPT},
                     {"role": "user", "content": code}],
        "max_tokens": max_tokens, "temperature": temperature,
    }).encode("utf-8")
    hdr = {"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"}
    last = ""
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, data=body, headers=hdr, method="POST")
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            return data["choices"][0]["message"]["content"] or ""
        except urllib.error.HTTPError as e:
            last = f"HTTP {e.code}: {e.read()[:200]!r}"
            if e.code in (429, 500, 502, 503, 529):
                time.sleep(2 ** attempt); continue
            break
        except Exception as e:
            last = repr(e); time.sleep(2 ** attempt)
    print(f"  [warn] api fail: {last}", file=sys.stderr)
    return ""


def run_api(test, args) -> list:
    key = os.environ.get(args.api_key_env, "")
    if not key:
        sys.exit(f"env {args.api_key_env} пуст — нужен ключ эндпоинта")
    cache_p = Path(args.out) / f"{args.tag}.raw.jsonl"
    cache_p.parent.mkdir(parents=True, exist_ok=True)
    cache = {}
    if cache_p.exists():                       # резюм: не переспрашиваем уже отвеченное
        for l in open(cache_p, encoding="utf-8"):
            r = json.loads(l); cache[r["key"]] = r["gen"]
    todo = [t for t in test if t["key"] not in cache]
    print(f"[api] model={args.model} n={len(test)} cached={len(test)-len(todo)} todo={len(todo)} conc={args.concurrency}")

    def work(t):
        gen = call_api(args.base_url, key, args.model, t["code"],
                       args.max_tokens, args.temperature, args.timeout)
        return t["key"], gen

    if todo:
        with cf.ThreadPoolExecutor(max_workers=args.concurrency) as ex, \
             open(cache_p, "a", encoding="utf-8") as cf_out:
            done = 0
            for k, gen in ex.map(work, todo):
                cache[k] = gen
                cf_out.write(json.dumps({"key": k, "gen": gen}, ensure_ascii=False) + "\n")
                cf_out.flush()
                done += 1
                if done % 25 == 0:
                    print(f"  …{done}/{len(todo)}", file=sys.stderr)
    return [{"key": t["key"], "truth": t["truth"], "pred": parse_pred(cache.get(t["key"], ""))}
            for t in test]


def load_preds(pred_path: str, test) -> list:
    """Внешние предсказания: {sha|code|key, classes}. Матчим к тесту по sha кода."""
    by_key = {}
    for line in open(pred_path, encoding="utf-8"):
        line = line.strip()
        if not line:
            continue
        r = json.loads(line)
        k = r.get("key") or r.get("sha") or (sha(r["code"]) if "code" in r else None)
        if k:
            by_key[k] = {c for c in r.get("classes", []) if c in TAXO}
    miss = sum(1 for t in test if t["key"] not in by_key)
    if miss:
        print(f"  [warn] {miss}/{len(test)} тест-примеров без предсказания → трактуем как пусто", file=sys.stderr)
    return [{"key": t["key"], "truth": t["truth"], "pred": by_key.get(t["key"], set())} for t in test]


def score(rows, tag: str, model: str = "") -> dict:
    tp = collections.Counter(); fp = collections.Counter(); fn = collections.Counter()
    exact = 0
    for r in rows:
        truth, pred = r["truth"], r["pred"]
        if truth == pred:
            exact += 1
        for c in truth | pred:
            if c in truth and c in pred: tp[c] += 1
            elif c in pred:              fp[c] += 1
            else:                        fn[c] += 1
    per = {c: prf(tp[c], fp[c], fn[c]) for c in ALL_CLASSES}
    macro = lambda cs: round(sum(per[c]["F1"] for c in cs) / max(1, len(cs)), 3)
    micro = lambda cs: prf(sum(tp[c] for c in cs), sum(fp[c] for c in cs), sum(fn[c] for c in cs))
    return {
        "tag": tag, "model": model, "n": len(rows),
        "exact_match": round(exact / max(1, len(rows)), 3),
        "macro_F1_all": macro(ALL_CLASSES),
        "macro_F1_classic": macro(GROUPS["classic"]),
        "macro_F1_ai_native": macro(GROUPS["ai_native"]),
        "micro_classic": micro(GROUPS["classic"]),
        "micro_ai_native": micro(GROUPS["ai_native"]),
        "per_class": per,
    }


def leaderboard(runs_dir: str, md_out: str):
    runs = []
    for p in sorted(Path(runs_dir).glob("*.json")):
        try:
            runs.append(json.load(open(p, encoding="utf-8")))
        except Exception:
            pass
    runs = [r for r in runs if "macro_F1_all" in r]
    runs.sort(key=lambda r: r["macro_F1_ai_native"], reverse=True)
    lines = ["# AI-SaaS AppSec Benchmark — Leaderboard",
             "",
             f"held-out n={runs[0]['n'] if runs else '?'} · метрика: multi-label F1 · "
             "сортировка по macro-F1 (ai/rag-native)", "",
             "| # | run | model | exact | macro-F1 all | **macro-F1 ai/rag** | macro-F1 classic |",
             "|---|-----|-------|-------|--------------|---------------------|------------------|"]
    for i, r in enumerate(runs, 1):
        lines.append(f"| {i} | {r['tag']} | {r.get('model','')} | {r['exact_match']} | "
                     f"{r['macro_F1_all']} | **{r['macro_F1_ai_native']}** | {r['macro_F1_classic']} |")
    md = "\n".join(lines) + "\n"
    Path(md_out).write_text(md, encoding="utf-8")
    print(md)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--test", help="held-out тест-сет (val-формат или {code,classes})")
    ap.add_argument("--tag", default="run")
    ap.add_argument("--out", default="data/bench/models/")
    # источники предсказаний
    ap.add_argument("--api", action="store_true")
    ap.add_argument("--pred-file")
    ap.add_argument("--score", help="пересчитать из готового *.result.json нельзя; дать raw через --pred-file")
    # api-параметры
    ap.add_argument("--base-url", default="https://api.router.ai/v1")
    ap.add_argument("--api-key-env", default="ROUTERAI_KEY")
    ap.add_argument("--model", default="")
    ap.add_argument("--max-tokens", type=int, default=128)
    ap.add_argument("--temperature", type=float, default=0.0)
    ap.add_argument("--timeout", type=int, default=90)
    ap.add_argument("--concurrency", type=int, default=8)
    # лидерборд
    ap.add_argument("--leaderboard")
    ap.add_argument("--md", default="data/bench/LEADERBOARD.md")
    args = ap.parse_args()

    if args.leaderboard:
        leaderboard(args.leaderboard, args.md)
        return

    if not args.test:
        sys.exit("нужен --test")
    test = load_test(args.test)
    print(f"[test] {args.test} n={len(test)} "
          f"позитивных-меток={sum(len(t['truth']) for t in test)}")

    if args.api:
        rows = run_api(test, args)
        model = args.model
    elif args.pred_file:
        rows = load_preds(args.pred_file, test)
        model = "(pred-file)"
    else:
        sys.exit("выбери источник: --api | --pred-file")

    res = score(rows, args.tag, model)
    Path(args.out).mkdir(parents=True, exist_ok=True)
    out_p = Path(args.out) / f"{args.tag}.json"
    json.dump(res, open(out_p, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    print(f"\n[{args.tag}] exact={res['exact_match']}  macro-all={res['macro_F1_all']}  "
          f"ai/rag={res['macro_F1_ai_native']}  classic={res['macro_F1_classic']}")
    print(f"  → {out_p}")


if __name__ == "__main__":
    main()
