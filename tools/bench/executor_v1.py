#!/usr/bin/env python3
"""Экзекьютер v1 (exploit-reasoning, без sandbox): для real-repo кандидатов сильный судья
(Sonnet/RouterAI) СТРОИТ атаку, а не оценивает. Не-эксплуатируемо если нет user-ввода/есть guard/
library/demo/local. Гипотеза: exploit-construction фрейминг > binary-judge по precision (пробивает ~15%).
Сравнение с binary-судьями (Верификатор 17, Gemma 7 выживших)."""
import argparse, json, os, re, sys, time, urllib.request, warnings, collections
from concurrent.futures import ThreadPoolExecutor, as_completed
warnings.filterwarnings("ignore")
from tree_sitter_languages import get_parser

EXT2LANG = {".py": "python", ".ts": "typescript", ".tsx": "typescript", ".js": "javascript",
            ".jsx": "javascript", ".mjs": "javascript"}
FUNC = {"function_definition", "function_declaration", "method_definition", "arrow_function",
        "function", "function_expression"}
CODE_EXT = tuple(EXT2LANG)
_p = {}

SYS_EXEC = (
    "Ты — Экзекьютер: red-team эксплойт-инженер. Дают код + класс-кандидат уязвимости. Твоя задача — "
    "ПОСТРОИТЬ конкретную атаку, НЕ просто оценить. Определи: (1) точку недоверенного/внешнего ввода "
    "(user request / uploaded file / external API / retrieved content); (2) путь ввод→опасный sink; "
    "(3) какие guard'ы должны ОТСУТСТВОВАТЬ на пути (auth / tenant-фильтр / sanitizer / ownership-check). "
    "Уязвимость ЭКСПЛУАТИРУЕМА только если ты строишь РАБОЧУЮ атаку с учётом контекста. НЕ эксплуатируемо, "
    "если: ввод НЕ пользовательский (локальные файлы/конфиг/hardcoded), ИЛИ guard на пути есть, ИЛИ это "
    "library-internal / demo / single-tenant без чужих данных. Ответь РОВНО одним JSON и ничего больше: "
    "{{\"exploitable\": true|false, \"input\": \"<источник или none>\", \"chain\": \"<кратко путь>\", "
    "\"poc\": \"<payload или ->\"}}. Класс-кандидат: {cls}.")


def parser_for(ext):
    lang = EXT2LANG.get(ext)
    if not lang:
        return None
    if lang not in _p:
        try:
            _p[lang] = get_parser(lang)
        except Exception:
            _p[lang] = None
    return _p[lang]


def enclosing(path, line):
    ext = os.path.splitext(path)[1]
    p = parser_for(ext)
    try:
        code = open(path, "rb").read()
    except Exception:
        return ""
    if not p:
        return code.decode("utf-8", "ignore")[:6000]
    try:
        t = p.parse(code)
    except Exception:
        return code.decode("utf-8", "ignore")[:6000]
    tgt = line - 1; best = None; st = [t.root_node]
    while st:
        n = st.pop()
        if n.start_point[0] <= tgt <= n.end_point[0]:
            if n.type in FUNC:
                best = n
            st.extend(n.children)
    if not best:
        return code.decode("utf-8", "ignore")[:6000]
    sb = best.start_byte; par = best.parent
    if par and "decorat" in par.type:
        sb = par.start_byte
    return code[sb:best.end_byte].decode("utf-8", "ignore")[:7000]


BASE = os.environ.get("ROUTERAI_BASE_URL", "https://routerai.ru/api/v1").rstrip("/")
MODEL = os.environ.get("ROUTERAI_MODEL", "anthropic/claude-sonnet-4.6")
KEY = os.environ.get("ROUTERAI_API_KEY", "")


def ask(cls, code):
    body = json.dumps({"model": MODEL, "temperature": 0,
                       "messages": [{"role": "system", "content": SYS_EXEC.format(cls=cls)},
                                    {"role": "user", "content": (code or "")[:12000]}]}).encode()
    req = urllib.request.Request(BASE + "/chat/completions", data=body,
                                 headers={"Authorization": "Bearer " + KEY, "Content-Type": "application/json"})
    for _ in range(3):
        try:
            with urllib.request.urlopen(req, timeout=90) as r:
                txt = json.loads(r.read())["choices"][0]["message"]["content"]
            m = re.search(r'"exploitable"\s*:\s*(true|false)', txt, re.I)
            expl = (m.group(1).lower() == "true") if m else None
            ch = re.search(r'"chain"\s*:\s*"([^"]{0,120})"', txt)
            return expl, (ch.group(1) if ch else "")
        except Exception:
            time.sleep(2)
    return None, ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--findings", default="realrepo_findings.json")
    ap.add_argument("--out", default="data/bench/executor_v1.json")
    ap.add_argument("--workers", type=int, default=8)
    a = ap.parse_args()
    global KEY
    if not KEY and os.path.exists("/root/RedTeam/.ra_key"):
        KEY = open("/root/RedTeam/.ra_key").read().strip()
    if not KEY:
        sys.exit("нет ROUTERAI_API_KEY / .ra_key")

    d = json.load(open(a.findings, encoding="utf-8"))
    pairs = {}
    for r in d.get("results", []):
        path = r["path"]
        if path.endswith(CODE_EXT):
            cls = r.get("extra", {}).get("metadata", {}).get("class")
            if cls:
                pairs.setdefault((path, cls), r["start"]["line"])
    items = list(pairs.items())
    print(f"[executor] кандидатов={len(items)}  модель={MODEL}", file=sys.stderr)

    surv = []; per = collections.Counter(); per_e = collections.Counter()

    def work(item):
        (path, cls), line = item
        code = enclosing(path, line)
        expl, chain = ask(cls, code)
        return path, cls, line, expl, chain

    with ThreadPoolExecutor(max_workers=a.workers) as ex:
        for i, fut in enumerate(as_completed([ex.submit(work, it) for it in items]), 1):
            path, cls, line, expl, chain = fut.result()
            per[cls] += 1
            if expl:
                per_e[cls] += 1
                surv.append({"path": path.replace("realrepo/", ""), "line": line, "cls": cls, "chain": chain})
            print(f"{i}/{len(items)}", file=sys.stderr, flush=True)

    print(f"\n[executor] ЭКСПЛУАТИРУЕМО {len(surv)}/{len(items)}")
    for c in sorted(per):
        print(f"  {c:24} {per_e[c]:>3}/{per[c]:<3}")
    print("\n=== ЭКСПЛУАТИРУЕМЫЕ (attack-chain) ===")
    for s in surv:
        print(f"  [{s['cls']:16}] {s['path'][:50]}:{s['line']}  → {s['chain'][:70]}")
    json.dump({"model": MODEL, "n": len(items), "exploitable": len(surv),
               "per_class": {c: [per_e[c], per[c]] for c in per}, "survivors": surv},
              open(a.out, "w"), ensure_ascii=False, indent=1)


if __name__ == "__main__":
    main()
