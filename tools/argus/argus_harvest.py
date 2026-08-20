#!/usr/bin/env python3
"""
Red Team AI — 👁 АРГУС / HARVEST: непрерывный сбор РЕАЛЬНЫХ подтверждённых находок.

Роль в маховике: широта классов для Мутанта. Сид-пул Мутанта тонкий (Экзекьютер на паре
prod-репо дал b8/d3/d4) — Аргус его расширяет, прогоняя ПОТОК реальных репо через
Semgrep Layer-0 → Экзекьютер и собирая confirmed real-seeds с lineage.

Поток (без GPU в этом процессе — судит РАЗВЁРНУТЫЙ Экзекьютер по HTTP):
  1) кандидаты: либо готовый Semgrep-json (--findings), либо скан каталога (--scan DIR)
     кастомными правилами tools/semgrep-rules/ (greenfield AI-native).
  2) для каждого уник (path,class): enclosing-функция (tree-sitter).
  3) POST {class, code} → серв Экзекьютера (/executor) → exploitable?
  4) exploitable=true → append в confirmed_seeds.jsonl с lineage (repo/path/line/class/ref),
     дедуп против уже собранного. Эти сиды кормят Мутанта (mutant_exec.py --confirmed).

Экзекьютер — РАЗВЁРНУТЫЙ сервис (serve_executor.py, :8904): Аргус не грузит модель,
масштабируется параллельно, работает с любым выбранным судьёй (Mistral/Seed).

Запуск:
  # готовые Semgrep-кандидаты (напр. prodrepo_findings.json):
  py tools/argus/argus_harvest.py --findings prodrepo_findings.json --src-prefix prodrepo \
     --executor-url http://127.0.0.1:8904
  # или скан каталога с репо:
  py tools/argus/argus_harvest.py --scan /data/repos --executor-url http://127.0.0.1:8904
"""
from __future__ import annotations
import argparse, json, os, re, subprocess, sys, urllib.request, warnings, collections
warnings.filterwarnings("ignore")
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "bench"))
sys.path.insert(0, str(ROOT / "tools" / "analysis"))
sys.path.insert(0, str(ROOT / "tools" / "context"))
sys.path.insert(0, str(ROOT / "tools" / "codeql"))
from executor_rr_local import enclosing  # noqa: E402  (tree-sitter enclosing, общий с бенчем)
from path_filter import is_noise_path  # noqa: E402  (Layer-0 отсечка systematic-FP путей)
from crossfile_context import build_crossfile_context  # noqa: E402  (Слой-1 cross-file источник ввода)
from codeql_gate import codeql_scan  # noqa: E402  (CodeQL taint-гейт: классик source→sink + путь)

RULES = str(ROOT / "tools" / "semgrep-rules")
CODE_EXT = (".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".sql")   # .sql для b1-missing-rls (миграции)


def resolve_path(path, prefix):
    for c in (path, f"{prefix}/{path}" if prefix else path, path.replace(f"{prefix}/", "") if prefix else path):
        if os.path.exists(c):
            return c
    return path


SEMGREP_BIN = os.environ.get("SEMGREP_BIN", "semgrep")  # на боксе без PATH: SEMGREP_BIN=/.../bin/semgrep
# + готовые AI-taint наборы из registry (63 правила p/ai-best-practices: d4/b8/b5/MCP, LangChain/LlamaIndex).
# Для air-gap — вендорить в tools/semgrep-rules/vendor/. Через запятую; env-override; "" = только свои.
SEMGREP_EXTRA = os.environ.get("SEMGREP_EXTRA_CONFIG", "p/ai-best-practices")


def semgrep_scan(target):
    """Свои правила (вся RULES-папка, вкл. b5b) + готовые AI-taint (p/ai-best-practices) → (path,line,class)."""
    cmd = [SEMGREP_BIN, "scan", "--config", RULES]
    for cfg in (c.strip() for c in SEMGREP_EXTRA.split(",") if c.strip()):
        cmd += ["--config", cfg]
    cmd += ["--json", "--quiet", "--no-git-ignore", "--timeout", "30", "--max-target-bytes", "2000000", target]
    env = dict(os.environ, PATH=os.environ.get("PATH", ""))
    out = subprocess.run(cmd, capture_output=True, text=True, env=env).stdout
    return json.loads(out) if out.strip() else {"results": []}


def _map_check_id(cid):
    """ai-best-practices/сторонние правила без нашего metadata.class → наш 17-класс по ключевым словам."""
    c = cid.lower()
    for kw, cls in (("prompt-injection", "b5_prompt_injection"), ("prompt_injection", "b5_prompt_injection"),
                    ("system-prompt", "d5_sysprompt_leak"), ("sysprompt", "d5_sysprompt_leak"),
                    ("ssrf", "d2_ssrf"), ("request-forgery", "d2_ssrf"),
                    ("os-command", "a5_cmdi"), ("command-injection", "a5_cmdi"), ("subprocess", "a5_cmdi"),
                    ("sql", "a3_sqli"), ("xss", "a4_xss"),
                    ("code-injection", "d4_insecure_output"), ("eval", "d4_insecure_output"),
                    ("deserial", "d4_insecure_output"), ("pickle", "d4_insecure_output"),
                    ("sandbox", "b8_sandbox_escape"), ("rag", "d3_rag_ingest"), ("ingest", "d3_rag_ingest"),
                    ("vector", "c2_vector_egress"), ("embedding", "c1_embed_egress")):
        if kw in c:
            return cls
    return cid.split(".")[-1] if cid else None


def load_candidates(findings_json, prefilter=True):
    d = json.load(open(findings_json, encoding="utf-8")) if isinstance(findings_json, str) else findings_json
    pairs = {}
    dropped = 0
    for r in d.get("results", []):
        cls = r.get("extra", {}).get("metadata", {}).get("class") or _map_check_id(r.get("check_id", ""))
        p = r.get("path", "")
        if cls and p.endswith(CODE_EXT):
            if prefilter and is_noise_path(p):  # Layer-0: тест/build/вендор/доки = systematic-FP
                dropped += 1
                continue
            pairs.setdefault((p, cls), r["start"]["line"])
    if prefilter:
        print(f"[argus] path-prefilter отсёк {dropped} systematic-FP путей", file=sys.stderr)
    return [{"path": p, "cls": c, "line": ln} for (p, c), ln in pairs.items()]


_SINK_URL = os.environ.get("HARVEST_SINK_URL", "")        # durable-сток на app-tier
_SINK_SECRET = os.environ.get("HARVEST_SINK_SECRET", "")


def sink_push(cls, code, path, line):
    """Confirmed-seed → durable-сток app-tier (переживает падёж бокса). Best-effort, дедуп на той стороне."""
    if not (_SINK_URL and _SINK_SECRET):
        return
    try:
        body = json.dumps({"code": code[:6000], "cls": cls, "path": path, "line": line,
                           "src": "argus_harvest"}).encode()
        req = urllib.request.Request(_SINK_URL, data=body, method="POST",
                                     headers={"Content-Type": "application/json", "X-Sink-Secret": _SINK_SECRET})
        urllib.request.urlopen(req, timeout=8).read()
    except Exception:
        pass


def judge(url, cls, code, timeout=180):
    body = json.dumps({"class": cls, "code": code[:11000]}).encode()
    req = urllib.request.Request(url.rstrip("/") + "/executor", data=body,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return bool(json.loads(r.read()).get("exploitable"))
    except Exception:
        return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--findings", help="готовый Semgrep-json (иначе --scan)")
    ap.add_argument("--scan", help="каталог с репо — прогнать Semgrep кастомными правилами")
    ap.add_argument("--src-prefix", default="", help="репо-корень для резолва путей")
    ap.add_argument("--executor-url", default="http://127.0.0.1:8904")
    ap.add_argument("--out", default=str(ROOT / "data" / "argus" / "confirmed_seeds.jsonl"))
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--cap-per-class", type=int, default=0,
                    help="макс. confirmed-сидов на класс (0=без лимита) — против перекоса/переобучения")
    ap.add_argument("--ref", default="HEAD", help="метка версии кода (commit/HEAD) в lineage")
    ap.add_argument("--no-prefilter", action="store_true", help="отключить Layer-0 path-prefilter")
    ap.add_argument("--context", action="store_true", help="#1: обогащать file-контекстом (источник ввода) — precision")
    ap.add_argument("--crossfile", action="store_true", help="Слой-1: cross-file call-graph контекст источника ввода (сильнее --context)")
    ap.add_argument("--codeql", action="store_true", help="union-гейт: + CodeQL taint (классик source→sink) с taint-путём в Экзекьютер")
    ap.add_argument("--lang", default="python", help="язык для CodeQL (python/javascript/java/go)")
    a = ap.parse_args()
    pf = not a.no_prefilter

    if a.scan:
        print(f"[argus] Semgrep-скан {a.scan}...", file=sys.stderr)
        cand = load_candidates(semgrep_scan(a.scan), prefilter=pf)
    elif a.findings:
        cand = load_candidates(a.findings, prefilter=pf)
    else:
        sys.exit("нужен --findings ИЛИ --scan")

    if a.codeql:  # union-гейт: CodeQL taint добавляет reasoning-классы (SSRF/eval), что Semgrep слеп
        src = a.scan or a.src_prefix or "."
        print(f"[argus] CodeQL taint-скан {src} ({a.lang})...", file=sys.stderr)
        try:
            cq = codeql_scan(src, a.lang)
            have = {(c["path"], c["cls"], c["line"]) for c in cand}
            added = 0
            for c in cq:
                k = (c["path"], c["cls"], c["line"])
                if k not in have:
                    cand.append({"path": c["path"], "cls": c["cls"], "line": c["line"],
                                 "taint_path": c.get("taint_path")})
                    have.add(k); added += 1
                else:  # обогатим существующий (Semgrep) кандидат taint-путём CodeQL
                    for e in cand:
                        if (e["path"], e["cls"], e["line"]) == k:
                            e["taint_path"] = c.get("taint_path")
            print(f"[argus] CodeQL union +{added} → всего {len(cand)}", file=sys.stderr)
        except Exception as ex:
            print(f"[argus] CodeQL пропущен: {ex}", file=sys.stderr)
    print(f"[argus] уник кандидатов (path,class)={len(cand)}", file=sys.stderr)

    # дедуп против уже собранного
    outp = Path(a.out); outp.parent.mkdir(parents=True, exist_ok=True)
    seen = set(); existing_cls = collections.Counter()
    if outp.exists():
        for l in open(outp, encoding="utf-8"):
            try:
                r = json.loads(l); seen.add((r["path"], r["cls"], r["line"])); existing_cls[r["cls"]] += 1
            except Exception:
                pass

    def build_context(fpath):
        """#1 контекст: file-header (импорты + сигналы источника ввода) — даёт Экзекьютеру понять,
        внешний ли ввод. Дёшево, file-local (без call-graph). Отсекает self-controlled-FP."""
        try:
            lines = open(fpath, encoding="utf-8", errors="ignore").read().split("\n")
        except Exception:
            return ""
        imp = [l for l in lines[:60] if re.match(r"\s*(import |from |const .*require\(|@app\.route|@router|export )", l)][:12]
        src = [l.strip() for l in lines if re.search(r"req\.(body|query|params|files)|request\.(json|form|files|args)|\.upload|multipart|@app\.(post|get|route)|@router\.(post|get)|params\[|searchParams", l)][:6]
        if not imp and not src:
            return ""
        return ("=== КОНТЕКСТ ФАЙЛА (импорты + возможные точки внешнего ввода) ===\n"
                + "\n".join(imp) + ("\n-- источники ввода в файле --\n" + "\n".join(src) if src else "")
                + "\n=== КОД-КАНДИДАТ ===\n")

    def work(c):
        key = (c["path"], c["cls"], c["line"])
        if key in seen:
            return None
        if a.cap_per_class and (existing_cls[c["cls"]] + kept[c["cls"]]) >= a.cap_per_class:
            return None                       # класс уже добрал кап — не тратим Экзекьютер (баланс)
        fpath = resolve_path(c["path"], a.src_prefix)
        code = enclosing(fpath, c["line"])
        if not code or len(code.strip()) < 40:
            return None
        if c.get("taint_path"):  # CodeQL: РЕАЛЬНЫЙ data-flow путь source→sink = точный cross-file контекст
            tp = " → ".join(c["taint_path"])
            code = ("=== TAINT-ПУТЬ (CodeQL data-flow, source→sink) ===\n" + tp +
                    "\n=== КОД-КАНДИДАТ ===\n" + code)
        elif a.crossfile:  # Слой-1: cross-file call-graph трассировка источника ввода (сильный рычаг)
            try:
                ctx = build_crossfile_context(a.src_prefix or ".", fpath, c["line"])
            except Exception:
                ctx = ""
            code = ctx + code if ctx else code
        elif a.context:  # #1: file-local контекст (источник ввода) для отсева self-controlled-FP
            code = build_context(fpath) + code
        expl = judge(a.executor_url, c["cls"], code)
        return (c, code, expl)

    kept = collections.Counter(); per = collections.Counter(); n_new = 0
    with open(outp, "a", encoding="utf-8") as f, ThreadPoolExecutor(max_workers=a.workers) as ex:
        for fut in as_completed([ex.submit(work, c) for c in cand]):
            res = fut.result()
            if not res:
                continue
            c, code, expl = res
            per[c["cls"]] += 1
            if expl:  # РЕАЛЬНАЯ подтверждённая находка → сид для Мутанта
                if a.cap_per_class and (existing_cls[c["cls"]] + kept[c["cls"]]) >= a.cap_per_class:
                    continue                  # класс добрал кап — не пишем (баланс перед дообучением)
                kept[c["cls"]] += 1; n_new += 1
                f.write(json.dumps({
                    "path": c["path"], "line": c["line"], "cls": c["cls"], "code": code,
                    "source": "argus_harvest", "exploitable": True,
                    "lineage": {"repo_ref": a.ref, "path": c["path"], "line": c["line"], "class": c["cls"]},
                }, ensure_ascii=False) + "\n")
                f.flush()
                sink_push(c["cls"], code, c["path"], c["line"])   # + durable-сток app-tier

    print(f"\n[argus] confirmed real-seeds +{n_new} → {outp}")
    for cl in sorted(per):
        print(f"  {cl:22} {kept[cl]}/{per[cl]}")
    # для совместимости с mutant_exec --confirmed (ожидает {survivors:[{path,line,cls}]})
    surv = [{"path": r["path"], "line": r["line"], "cls": r["cls"]}
            for r in (json.loads(l) for l in open(outp, encoding="utf-8"))]
    seedj = outp.with_suffix(".seeds.json")
    json.dump({"n": len(surv), "exploitable": len(surv), "survivors": surv},
              open(seedj, "w"), ensure_ascii=False, indent=1)
    print(f"[argus] сиды для Мутанта → {seedj} (mutant_exec.py --confirmed {seedj.name})")


if __name__ == "__main__":
    main()
