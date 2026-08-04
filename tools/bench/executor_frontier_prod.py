#!/usr/bin/env python3
"""
Red Team AI — ФРОНТИР на РЕАЛЬНЫХ prod-репо (тот же набор кандидатов, что RedTeam).

Честное real-repo сравнение: все фронтир-модели судят ТЕ ЖЕ 196 prefiltered prod-кандидаты
в ТОЙ ЖЕ exploit-construction рамке (strict), что и локальный RedTeam-Экзекьютер. Egress
ТОЛЬКО для бенчмарка-конкурентов (не резидентная стадия). Выход: survivors каждой модели
→ потом слепая разметка объединения (ground-truth) → per-class precision на живом коде.

Запуск (на боксе, .ra_key): py tools/bench/executor_frontier_prod.py --findings prodrepo_findings.json --src-prefix prodrepo
"""
import argparse, json, os, re, sys, time, urllib.request, collections, warnings
warnings.filterwarnings("ignore")
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "bench"))
sys.path.insert(0, str(ROOT / "tools" / "analysis"))
from executor_rr_local import enclosing  # noqa: E402
from path_filter import is_noise_path     # noqa: E402

CODE_EXT = (".py", ".ts", ".tsx", ".js", ".jsx", ".mjs")
BASE = os.environ.get("ROUTERAI_BASE_URL", "https://routerai.ru/api/v1").rstrip("/")
# strict-рамка (та же, что RedTeam-strict) — честное сравнение
SYS_EXEC = (
    "Ты — Экзекьютер: red-team эксплойт-инженер. Дают код + класс-кандидат {cls}. ПОСТРОЙ "
    "конкретную атаку: определи (1) точку недоверенного внешнего ввода; (2) путь ввод→опасный "
    "sink; (3) отсутствующие guard'ы. ЭКСПЛУАТИРУЕМО ТОЛЬКО если ввод ЯВНО пользовательский/"
    "внешний, есть путь до sink и НЕТ guard. Иначе false. Ответь РОВНО одним JSON: "
    "{{\"exploitable\": true|false}}.")

MODELS = {
    "Sonnet":   "anthropic/claude-sonnet-4.6",
    "GPT-5.2":  "openai/gpt-5.2-chat",
    "Qwen235B": "qwen/qwen3-235b-a22b-2507",
    "DeepSeek": "deepseek/deepseek-chat",
    "GLM-5.2":  "z-ai/glm-5.2",
    "Kimi-K3":  "moonshotai/kimi-k3",
}  # Gemini убран — google/gemini-2.5-pro зависает через RouterAI


def load_key():
    k = os.environ.get("ROUTERAI_API_KEY", "")
    if not k:
        for p in ("/root/RedTeam/.ra_key", str(ROOT / ".ra_key")):
            if os.path.exists(p):
                k = open(p).read().strip(); break
    return k


def parse_expl(out):
    t = re.sub(r"<[^>]*think[^>]*>.*?</[^>]*think[^>]*>", "", out, flags=re.S | re.I)
    ms = re.findall(r'"exploitable"\s*:\s*(true|false)', t, re.I) or re.findall(r'\b(true|false)\b', t, re.I)
    return (ms[-1].lower() == "true") if ms else None


def ask(model, key, cls, code, timeout=90):
    body = json.dumps({"model": model, "temperature": 0,
                       "messages": [{"role": "system", "content": SYS_EXEC.format(cls=cls)},
                                    {"role": "user", "content": (code or "")[:12000]}]}).encode()
    req = urllib.request.Request(BASE + "/chat/completions", data=body,
                                 headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"})
    for _ in range(3):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return parse_expl(json.loads(r.read())["choices"][0]["message"]["content"])
        except Exception:
            time.sleep(2)
    return None


def resolve_path(path, prefix):
    for c in (path, f"{prefix}/{path}" if prefix else path):
        if os.path.exists(c):
            return c
    return path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--findings", default="prodrepo_findings.json")
    ap.add_argument("--src-prefix", default="prodrepo")
    ap.add_argument("--out", default=str(ROOT / "data" / "bench" / "frontier_prod.json"))
    ap.add_argument("--workers", type=int, default=8)
    a = ap.parse_args()
    key = load_key()
    if not key:
        sys.exit("нет .ra_key")

    d = json.load(open(a.findings, encoding="utf-8"))
    pairs = {}
    for r in d.get("results", []):
        cls = r.get("extra", {}).get("metadata", {}).get("class"); p = r.get("path", "")
        if cls and p.endswith(CODE_EXT) and not is_noise_path(p):  # тот же prefilter, что RedTeam
            pairs.setdefault((p, cls), r["start"]["line"])
    cands = [{"path": p, "cls": c, "line": ln,
              "code": enclosing(resolve_path(p, a.src_prefix), ln)} for (p, c), ln in pairs.items()]
    cands = [c for c in cands if c["code"] and len(c["code"].strip()) > 40]
    print(f"[frontier] кандидатов (prefiltered)={len(cands)}, моделей={len(MODELS)}", file=sys.stderr)

    result = {}
    for name, mid in MODELS.items():
        surv = []
        with ThreadPoolExecutor(max_workers=a.workers) as ex:
            futs = {ex.submit(ask, mid, key, c["cls"], c["code"]): c for c in cands}
            for f in as_completed(futs):
                c = futs[f]
                if f.result():
                    surv.append({"path": c["path"], "line": c["line"], "cls": c["cls"]})
        per = collections.Counter(s["cls"] for s in surv)
        result[name] = {"n_surv": len(surv), "survivors": surv, "per_class": dict(per)}
        print(f"[frontier] {name:10} survivors={len(surv)}/{len(cands)}  {dict(per)}", file=sys.stderr, flush=True)

    json.dump({"n_candidates": len(cands), "models": result}, open(a.out, "w"), ensure_ascii=False, indent=1)
    print(f"→ {a.out}")


if __name__ == "__main__":
    main()
