"""Worker scan-service (на GPU-боксе): repo → каскад → находки. HTTP для backend.

POST /scan {repo_url, tier} →
  git clone --depth 1 → Semgrep-гейт (наши правила) → кандидаты (file,line,class,code)
  → локальный Экзекьютер :8904 /executor (verdict+chain) → находки.
Backend обогащает cls→title/fix по каталогу. Порт 8910.
Env: SEMGREP_BIN, EXECUTOR_URL (deff http://127.0.0.1:8904), RULES_DIR.
"""
import json
import os
import re
import shutil
import subprocess
import tempfile

import httpx
from flask import Flask, jsonify, request

app = Flask(__name__)
SEMGREP = os.environ.get("SEMGREP_BIN", "semgrep")
EXECUTOR_URL = os.environ.get("EXECUTOR_URL", "http://127.0.0.1:8904")
RULES_DIR = os.environ.get("RULES_DIR", os.path.join(os.path.dirname(__file__), "..", "semgrep-rules"))

CLASSES = ["a3_sqli", "a5_cmdi", "b1_missing_rls", "b2_idor", "b2c_route_no_auth",
           "b3_service_role_client", "c3_cloud_misconfig", "c5_public_share", "d2_ssrf",
           "b5_prompt_injection", "b7_agent_tools", "b8_sandbox_escape", "c1_embed_egress",
           "c2_vector_egress", "d3_rag_ingest", "d4_insecure_output", "d5_sysprompt_leak",
           "b5b_cot_forgery", "openai-missing-moderation"]        # +2 расширение таксономии (19)


def _cls_of(check_id: str) -> str | None:
    cid = check_id.lower()
    for c in CLASSES:
        if c in cid or c.split("_")[0] in cid.split("."):
            return c
    return None


@app.get("/health")
def health():
    return "ok"


@app.get("/metrics")
def metrics():
    """Prometheus-метрики GPU-бокса: util/mem по картам + живость каскад-сервисов. Скрейпится через worker-tunnel:8910."""
    import subprocess as _sp
    import urllib.request as _u
    from flask import Response as _R
    out = []
    try:
        q = _sp.run(["nvidia-smi", "--query-gpu=index,utilization.gpu,memory.used,memory.total",
                     "--format=csv,noheader,nounits"], capture_output=True, text=True, timeout=8)
        out += ["# TYPE redteam_gpu_util_percent gauge", "# TYPE redteam_gpu_mem_used_mb gauge", "# TYPE redteam_gpu_mem_total_mb gauge"]
        for line in q.stdout.strip().splitlines():
            idx, util, used, total = [x.strip() for x in line.split(",")]
            out.append(f'redteam_gpu_util_percent{{gpu="{idx}"}} {util}')
            out.append(f'redteam_gpu_mem_used_mb{{gpu="{idx}"}} {used}')
            out.append(f'redteam_gpu_mem_total_mb{{gpu="{idx}"}} {total}')
    except Exception as e:
        out.append(f'# gpu query fail: {e}')
    out.append("# TYPE redteam_service_up gauge")
    for name, port in (("hound", 8902), ("executor", 8904), ("scan", 8910)):
        up = 0
        try:
            _u.urlopen(f"http://127.0.0.1:{port}/health", timeout=3); up = 1
        except Exception:
            up = 0
        out.append(f'redteam_service_up{{service="{name}"}} {up}')
    # 🧬👁 маховик: сколько реальных сидов накоплено (Аргус-harvest из прод) + Мутант-gold
    out.append("# TYPE redteam_flywheel_seeds gauge")
    for name, path in (("argus_confirmed", _SEED_POOL),
                       ("mutant_gold", "/root/RedTeam/data/mutant/mutant_gold.jsonl")):
        n = 0
        try:
            with open(path, encoding="utf-8") as fp:
                n = sum(1 for ln in fp if ln.strip())
        except Exception:
            n = 0
        out.append(f'redteam_flywheel_seeds{{source="{name}"}} {n}')
    return _R("\n".join(out) + "\n", mimetype="text/plain")


_EMBED_MODEL = os.environ.get("EMBED_MODEL", "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2")
_embedder = None


def _get_embedder():
    global _embedder
    if _embedder is None:
        from sentence_transformers import SentenceTransformer
        _embedder = SentenceTransformer(_EMBED_MODEL, device="cpu")   # CPU — не спорим с Мистралём за GPU
    return _embedder


@app.post("/embed")
def embed():
    """Эмбеддинги для семантического RAG саппорт-бота: {texts:[...]} → {embeddings:[[...],...]} (L2-normalized)."""
    d = request.get_json(force=True) or {}
    texts = d.get("texts") or []
    if not isinstance(texts, list) or not texts:
        return jsonify({"embeddings": []})
    texts = [str(t)[:2000] for t in texts[:64]]
    try:
        vecs = _get_embedder().encode(texts, normalize_embeddings=True).tolist()
        return jsonify({"embeddings": vecs})
    except Exception as e:
        return jsonify({"embeddings": [], "error": str(e)}), 500


@app.post("/chat")
def chat():
    """Passthrough к Экзекьютеру /chat (Мистраль) для саппорт-бота. Прод ходит сюда (8910)."""
    try:
        r = httpx.post(f"{EXECUTOR_URL}/chat", json=request.get_json(force=True) or {}, timeout=90)
        return jsonify(r.json())
    except Exception as e:
        return jsonify({"answer": "", "error": str(e)}), 502


# --- Контекст 2.0: cross-file data-flow на вход судьи (полнота/точность находок) ---
import sys as _sys
_CTXDIR = os.path.join(os.path.dirname(__file__), "..", "context")
if _CTXDIR not in _sys.path:
    _sys.path.insert(0, _CTXDIR)
try:
    from crossfile_context import build_crossfile_context as _build_ctx
except Exception as _e:
    print(f"[context import FAIL] {_e}", file=__import__("sys").stderr)
    _build_ctx = None
CONTEXT_ENABLE = os.environ.get("CONTEXT_ENABLE", "1") == "1"
CTX_MAXLEN = int(os.environ.get("CONTEXT_MAXLEN", "1800"))


def _ctx_for(repo_dir: str, cand: dict) -> str:
    """Cross-file контекст для кандидата (source→sink, callers, guards). Пусто при ошибке/выкл."""
    if not (_build_ctx and CONTEXT_ENABLE):
        return ""
    try:
        fp = os.path.join(repo_dir, cand.get("file", ""))
        return (_build_ctx(repo_dir, fp, int(cand.get("line", 0) or 0)) or "")[:CTX_MAXLEN]
    except Exception:
        return ""


_SEED_POOL = os.environ.get("SEED_POOL", "/root/RedTeam/data/argus/confirmed_seeds.jsonl")
_HARVEST = os.environ.get("HARVEST_SEEDS", "1") == "1"
_SINK_URL = os.environ.get("HARVEST_SINK_URL", "")        # напр. https://red-team.tech/internal/harvest-seed
_SINK_SECRET = os.environ.get("HARVEST_SINK_SECRET", "")  # общий секрет гейта (в .easm_secret на боксе)


def _harvest_seed(cls, code, repo, file, line):
    """👁 Аргус-интейк из живого прод-трафика: каждая confirmed mapped-находка → seed-пул с lineage.
    DURABLE: шлём на app-tier (переживает падёж бокса) + локальный файл как кэш. Best-effort."""
    if not _HARVEST or not code or not cls:
        return
    safe_repo = re.sub(r"//[^@/\s]+@", "//", repo or "")       # вырезать github-токен из auth-clone URL
    seed = {"code": code[:6000], "cls": cls, "repo": safe_repo, "path": file, "line": line, "src": "prod-scan"}
    # 1) durable-сток на app-tier (главное хранилище — не теряется при падеже бокса)
    if _SINK_URL and _SINK_SECRET:
        try:
            import httpx
            httpx.post(_SINK_URL, json=seed, headers={"X-Sink-Secret": _SINK_SECRET}, timeout=8)
        except Exception:
            pass
    # 2) локальный файл-кэш (fallback, если сток недоступен)
    try:
        os.makedirs(os.path.dirname(_SEED_POOL), exist_ok=True)
        with open(_SEED_POOL, "a", encoding="utf-8") as f:
            f.write(json.dumps(seed, ensure_ascii=False) + "\n")
    except Exception:
        pass


@app.post("/easm")
def easm():
    """👁 Аргус/EASM — скан внешней поверхности авторизованного домена (RoE-гейт на backend).
    subfinder→httpx→nuclei с редакцией. deep=true → Amass глубокий discovery."""
    d = request.get_json(force=True) or {}
    domain = (d.get("domain") or "").strip()
    if not domain:
        return jsonify({"error": "domain required"}), 422
    try:
        import easm_scan
        return jsonify(easm_scan.scan_domain(domain, deep=bool(d.get("deep"))))
    except Exception as e:
        return jsonify({"error": f"easm failed: {e}", "domain": domain, "hosts": [], "findings": []}), 500


@app.post("/scan")
def scan():
    d = request.get_json(force=True) or {}
    repo = (d.get("repo_url") or "").strip()
    tier = d.get("tier", "fast")
    if not re.match(r"^https?://", repo):
        return jsonify({"error": "repo_url http(s) required"}), 422

    import time as _t
    _ts = {}
    _t0 = _t.time()
    tmp = tempfile.mkdtemp(prefix="rtscan_")
    try:
        cl = subprocess.run(["git", "clone", "--depth", "1", "--quiet", repo, tmp],
                            capture_output=True, timeout=300)
        if cl.returncode != 0:
            return jsonify({"error": "clone failed", "detail": cl.stderr.decode()[:300]}), 400
        _ts["clone"] = round(_t.time() - _t0, 1); _m = _t.time()
        loc = _cloc(tmp)
        # ПОЛНЫЙ гейт (не огрызок): Semgrep+CodeQL+supply+isolation. CodeQL — только thorough (латентность).
        import full_gate as fg
        cands = fg.full_gate(tmp, codeql=(tier == "thorough"))
        _ts["gates"] = round(_t.time() - _m, 1); _m = _t.time()
        # Экзекьютер (vLLM AWQ, 11.08) судит ВСЕ mapped-кандидаты одним батчем → continuous batching
        # (~49x vs bnb-серийно). Немапленные (нативный CWE) — без суда (scanner-confirmed).
        # Судим ВСЕ кандидаты, включая нативные CWE (CodeQL): раньше их «подтверждали» вслепую (доверие
        # к сканеру) — это FP-фабрика. Теперь Экзекьютер верифицирует эксплуатируемость и даёт вектор/PoC
        # КАЖДОМУ, иначе находка не «подтверждена». Общее для любого репо. static — только фолбэк.
        JUDGE_NATIVE = os.environ.get("JUDGE_NATIVE_CWE", "1") == "1"
        judge_idx = list(range(len(cands))) if JUDGE_NATIVE else [i for i, c in enumerate(cands) if c.get("mapped", True)]
        # Контекст 2.0: cross-file data-flow на вход судьи (параллельно — grep per-кандидат)
        import concurrent.futures as _cf
        _tc = _t.time()
        with _cf.ThreadPoolExecutor(max_workers=8) as _ex:
            ctxs = list(_ex.map(lambda i: _ctx_for(tmp, cands[i]), judge_idx))
        _ts["context"] = round(_t.time() - _tc, 1); _m = _t.time()

        def _judge_class(c):
            if c.get("mapped", True):
                return c.get("cls")
            r = (c.get("rule") or c.get("cls") or "")     # нативный CWE: имя правила → читаемый класс для судьи
            return r.split("/")[-1].replace("-", " ").replace("_", " ") or "vulnerability"
        j_items = [{"class": _judge_class(cands[i]), "code": (ctxs[k] + cands[i].get("code", ""))}
                   for k, i in enumerate(judge_idx)]
        # 2-СТАДИЙНЫЙ СУДЬЯ: (1) дешёвый триаж binary+confidence на ВСЕХ →
        # (2) богатый вывод (PoC/fix) ТОЛЬКО на подтверждённых. Режет токены (большинство отклоняется дёшево).
        triages = _triage_batch(j_items)
        _ts["triage"] = round(_t.time() - _m, 1); _m2 = _t.time()
        # Триаж = ПЕРМИССИВНЫЙ фильтр: в rich идут exploitable ИЛИ confidence>=порог. ФИНАЛЬНОЕ
        # решение (exploitable) делает RICH-стадия (не триаж) — иначе двойная строгость режет recall.
        THRESH = float(os.environ.get("TRIAGE_THRESHOLD", "0.2"))   # пермиссивнее → recall (rich решает финально)
        rich_local = [k for k, tv in enumerate(triages)
                      if tv.get("exploitable") or (tv.get("confidence") or 0) >= THRESH]
        rich_res = _judge_batch([j_items[k] for k in rich_local]) if rich_local else []
        richmap = {k: rich_res[j] for j, k in enumerate(rich_local)}
        _ts["judge"] = round(_t.time() - _m2, 1)
        verdicts = []
        for k, tv in enumerate(triages):
            if k in richmap:                              # прошёл фильтр → RICH решает exploitable + даёт PoC/fix
                r = dict(richmap[k]); r["confidence"] = tv.get("confidence"); verdicts.append(r)
            else:                                         # низкая уверенность → не эксплуатируемо (без rich)
                verdicts.append({"exploitable": False, "confidence": tv.get("confidence"),
                                 "chain": tv.get("chain", ""), "attack_chain": tv.get("chain", "")})
        vmap = dict(zip(judge_idx, verdicts))
        CLS_SET = set(CLASSES)

        def _fallback_chain(c):                              # вместо пустых "hound:"/"isolation:" (косметика #4)
            g, r = c.get("gate", ""), c.get("rule", "")
            if r:
                return f"{g}: {r}"
            names = {"hound": "AI-детектор (Гончая) отметил класс",
                     "isolation": "изоляция-гейт, класс", "supply": "supply-гейт, класс"}
            pre = names.get(g)
            return f"{pre} {c.get('cls', '')}" if pre else (f"{g}: {c.get('cls', '')}" if g else c.get("cls", ""))
        findings = []
        for i, c in enumerate(cands):
            rich = {}
            cls = c["cls"]
            mapped = c.get("mapped", True)
            v = vmap.get(i)
            if v is not None:                                # прошёл Экзекьютер (наш класс ИЛИ нативный CWE)
                if v.get("class"):                           # реклассификация судьёй — И для non-mapped (#1):
                    cls = v["class"]                         # нативный CWE → наш класс, чинит вранье в заголовке
                fmapped = cls in CLS_SET                     # финальный класс в нашей таксономии после реклассификации?
                conf = "confirmed" if v.get("exploitable") else "uncertain"
                if conf == "confirmed" and fmapped:          # 👁 Аргус: в seed-пул маховика только НАШИ классы
                    _harvest_seed(cls, c.get("code", ""), d.get("repo_url", ""), c.get("file", ""), c.get("line", 0))
                chain = v.get("attack_chain") or v.get("chain", "") or _fallback_chain(c)
                rich = {"why": v.get("why", ""), "poc": v.get("poc", ""),
                        "fix": v.get("fix", ""), "fix_prompt": v.get("fix_prompt", ""),
                        "confidence_score": v.get("confidence")}
                mapped = fmapped or mapped
            else:                                            # судья отключён (fast-тир/JUDGE_NATIVE=0) → static-фолбэк
                conf = "static"
                chain = _fallback_chain(c)
            findings.append({"cls": cls, "mapped": mapped, "rule": c.get("rule", ""),
                            "file": c.get("file", ""), "line": c.get("line", 0), "gate": c.get("gate", ""),
                            "confidence": conf, "attack_chain": chain, **rich})
        # ── FP-РЕДУКЦИЯ (precision), ОБЩАЯ для любого репо — не подстройка под конкретный код ──
        # 1) Само-опровержение: судья сам сказал «нет источника / недостижимо» → это НЕ находка.
        #    Триггер = стандартная лексика вердикта модели (не строки конкретного репо). RU+EN.
        _NO_TAINT = ("нет внешнего ввода", "нет источник", "источник не найден", "не достигает",
                     "недостижим", "не контролируется атакующим", "не принимает внешнего",
                     "нет явного внешнего", "нет внешнего источник", "работает с локальными данными",
                     "внешнего источника ввода", "no external input", "no source", "no taint",
                     "input source found", "not reachable", "no attacker-controlled",
                     "does not take external", "no explicit external", "works with local")
        _f2 = []
        for f in findings:
            blob = (str(f.get("attack_chain", "")) + " " + str(f.get("why", ""))).lower()
            if any(m in blob for m in _NO_TAINT):
                if f.get("confidence") == "uncertain":
                    continue                                 # судья опроверг сам себя → выкидываем
                if f.get("confidence") == "confirmed":
                    f["confidence"] = "uncertain"            # само-противоречие → НЕ «подтверждено», демоут
            _f2.append(f)
        findings = _f2
        # 2) Кластер ПЕРВОПРИЧИНЫ (структурно): близкие строки одного класса в одном файле = одна находка
        #    + also_at[]. Схлопывает инфляцию (напр. одна функция на 4 строках ≠ 4 «high»). Дедуп (cls,file,line)
        #    здесь подмножество (расстояние 0 ≤ PROX). Порог в строках, не привязан к содержимому.
        PROX = int(os.environ.get("CLUSTER_PROX_LINES", "8"))
        _rank = {"confirmed": 3, "uncertain": 2, "static": 1}
        findings.sort(key=lambda f: (f.get("cls", ""), f.get("file", ""),
                                     -_rank.get(f.get("confidence"), 0), f.get("line", 0) or 0))
        _kept, _anchors = [], {}
        for f in findings:
            k = (f.get("cls", ""), f.get("file", ""))
            ln = f.get("line", 0) or 0
            anchor = next((a for a in _anchors.get(k, []) if abs((a.get("line", 0) or 0) - ln) <= PROX), None)
            if anchor is None:
                _kept.append(f); _anchors.setdefault(k, []).append(f)
            elif ln and ln not in (anchor.get("also_at") or []) and ln != anchor.get("line"):
                anchor.setdefault("also_at", []).append(ln)   # схлопнули в первопричину-якорь
        findings = _kept
        # 3) GROUNDING PoC (#2): судья иногда лепит ШАБЛОН класса на чужой язык (JS/Supabase-болванку на .py).
        #    Если PoC/fix явно на другом языке, чем файл — это галлюцинация → чистим (находку оставляем без PoC).
        _JS_SIG = re.compile(r"(const |let |=>|await\s+fetch|db\.from\(|require\(|session\.user|\.eq\(|res\.json|document\.)")
        _PY_SIG = re.compile(r"(import os|os\.system|def |print\(|__name__|subprocess|self\.)")
        _JS_EXT = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".vue", ".svelte")
        for f in findings:
            fp = (f.get("file") or "").lower()
            is_py, is_js = fp.endswith(".py"), fp.endswith(_JS_EXT)
            for key in ("poc", "fix"):
                code = str(f.get(key) or "")
                if not code:
                    continue
                mism = (is_py and _JS_SIG.search(code) and not _PY_SIG.search(code)) or \
                       (is_js and _PY_SIG.search(code) and not _JS_SIG.search(code))
                if mism:
                    f[key] = ""; f["_poc_grounded"] = True    # снят галлюцинированный PoC (язык не совпал с файлом)
        # 3b) SINK↔PAYLOAD CONSISTENCY: PoC-payload должен соответствовать типу sink класса.
        #     Напр. «DROP TABLE» (SQL-payload) в LLM/prompt-sink (b5/d4/d5) — галлюцинация: model-параметр
        #     идёт в OpenAI-API, не в SQL. Несоответствие → снять PoC + ДЕМОУТ confirmed→uncertain
        #     (эксплуатируемость НЕ доказана: judge придумал вектор не из этого sink).
        _PAY_SQL = re.compile(r"(drop\s+table|union\s+select|'\s*or\s+'1'\s*=\s*'1|--\s*$|;\s*(drop|delete|insert)\b)", re.I)
        _PAY_SHELL = re.compile(r"(;\s*(rm|cat|curl|wget|nc|bash|sh)\b|\|\s*(sh|bash)\b|`[^`]+`|\$\([^)]+\))")
        _PAY_XSS = re.compile(r"(<script|onerror\s*=|<img\s+src|javascript:|onload\s*=)", re.I)
        # какие payload-типы УМЕСТНЫ для sink каждого класса (остальные = несоответствие)
        _SINK_OK = {
            "a3_sqli": {"sql"}, "a5_cmdi": {"shell"}, "path_traversal": {"path"},
            "d2_ssrf": {"url"}, "a4_xss": {"xss"}, "d4_insecure_output": {"xss", "shell"},
            "b8_sandbox_escape": {"shell", "py"}, "b7_agent_tools": {"shell", "py"},
            "unsafe_deserialization": {"py", "shell"},
            # LLM/prompt-sink: НЕ sql/shell/xss в payload — вектор через естественный язык/инструкцию
            "b5_prompt_injection": {"nl"}, "b5b_cot_forgery": {"nl"}, "d5_sysprompt_leak": {"nl"},
            "d3_rag_ingest": {"nl"}, "c1_embed_egress": {"nl"}, "c2_vector_egress": {"nl"},
        }
        for f in findings:
            if f.get("confidence") != "confirmed":
                continue
            cls = f.get("cls", "")
            ok = _SINK_OK.get(cls)
            if not ok:
                continue
            blob = str(f.get("poc") or "") + " " + str(f.get("attack_chain") or "")
            pays = set()
            if _PAY_SQL.search(blob):   pays.add("sql")
            if _PAY_SHELL.search(blob): pays.add("shell")
            if _PAY_XSS.search(blob):   pays.add("xss")
            # payload обнаружен И ни один из них не уместен для sink → несоответствие
            if pays and not (pays & ok):
                f["poc"] = ""; f["confidence"] = "uncertain"; f["_sink_payload_mismatch"] = True
        # 3c) КЛАСС-СПЕЦИФИЧНЫЕ precision-гарды (по реальному тесту: judge overclaim на d2/b3/b2).
        # Известные хосты API — атакующий НЕ контролирует хост → httpx/fetch к ним НЕ SSRF.
        _CONST_HOST = re.compile(
            r"(github\.com|api\.openai\.com|api\.groq\.com|api\.mistral\.ai|api\.anthropic\.com|"
            r"googleapis\.com|api\.yookassa\.ru|yoomoney\.ru|api\.robokassa|api\.telegram\.org|"
            r"huggingface\.co|api\.cohere|\.azure\.com|amazonaws\.com/[a-z0-9-]+/)", re.I)
        # Клиентский префикс env — признак реальной достижимости ключа с клиента (b3).
        _CLIENT_ENV = re.compile(r"(VITE_|NEXT_PUBLIC_|REACT_APP_|PUBLIC_|import\.meta\.env|process\.env\.NEXT_PUBLIC)")
        # Server-route маркеры (Next.js/Express API) — код на СЕРВЕРЕ, ключ там серверный (не b3).
        _SERVER_ROUTE = re.compile(r"(/api/|route\.(ts|js)|app\.(get|post|put|delete)\(|@app\.route|Depends\()")
        # b2_idor намеренно НЕ гардим правилом: judge почти всегда пишет «владелец» в chain (overclaim
        # неотличим от реального IDOR без анализа auth-middleware вне сниппета) → риск потерять реальные.
        for f in findings:
            if f.get("confidence") != "confirmed":
                continue
            cls = f.get("cls", ""); code = str(f.get("code") or "")
            blob = str(f.get("poc") or "") + " " + str(f.get("attack_chain") or "") + " " + str(f.get("why") or "")
            # (1) SSRF к константному хосту → не эксплуатируемо (хост не атакерский, атакующий не задаёт URL)
            if cls == "d2_ssrf" and _CONST_HOST.search(code + " " + blob) and "169.254" not in blob:
                f["poc"] = ""; f["confidence"] = "uncertain"; f["_ssrf_const_host"] = True
            # (2) b3: ключ на server-route без клиентского префикса → серверный ключ, не достижим с клиента
            elif cls == "b3_service_role_client" and _SERVER_ROUTE.search(code) and not _CLIENT_ENV.search(code):
                f["poc"] = ""; f["confidence"] = "uncertain"; f["_b3_server_side"] = True
        # 4) ДЕПРИОРИТЕТ не-прод путей (tests/docs/eval/examples/fixtures/samples) — не поверхность атаки.
        #    Детекторный шум (hound/isolation без подтверждения судьёй) здесь = FP → дроп.
        #    Судья-подтверждённое НЕ теряем, но демоутим: не-прод не бывает «подтверждено» → uncertain + low_priority.
        _NONPROD = re.compile(
            r"(^|/)(tests?|spec|__tests__|docs?|eval|examples?|fixtures?|samples?|demos?|mocks?|benchmarks?)(/|$)"
            r"|(\.|_|/)(test|spec)\.", re.I)
        _NOISE_GATES = {"hound", "isolation"}
        _f4 = []
        for f in findings:
            if not _NONPROD.search((f.get("file") or "").lower()):
                _f4.append(f); continue
            f["low_priority"] = True
            if f.get("confidence") == "confirmed":
                f["confidence"] = "uncertain"            # не-прод путь → максимум «подозрительно», не «подтверждено»
            elif f.get("gate") in _NOISE_GATES:
                continue                                 # неподтверждённый детекторный сигнал на не-прод = FP → дроп
            _f4.append(f)
        findings = _f4
        findings.sort(key=lambda f: 1 if f.get("low_priority") else 0)   # не-прод — в хвост (стабильно)
        # Секрет-вахта (gitleaks, аддон secrets) — детерминированно, без Экзекьютера
        if d.get("secrets"):
            _m = _t.time()
            for s in fg.secret_scan(tmp):
                findings.append({"cls": "secret_leak", "file": s.get("file", ""), "line": s.get("line", 0),
                                "gate": "gitleaks", "confidence": "confirmed",
                                "attack_chain": f"Секрет ({s.get('rule','')}) в {s.get('file','')}:{s.get('line',0)}"})
            _ts["secrets"] = round(_t.time() - _m, 1)
        # ПДн-детектор 152-ФЗ (аддон pdn) — детерминированно, значения МАСКИРУЮТСЯ
        if d.get("pii"):
            _m = _t.time()
            try:
                import pii as _pii
                for p in _pii.scan_repo(tmp):
                    findings.append({"cls": p["cls"], "file": p.get("file", ""), "line": p.get("line", 0),
                                     "gate": "pdn", "confidence": "confirmed", "title": p.get("title", ""),
                                     "attack_chain": p.get("attack_chain", "")})
            except Exception as _e:
                print(f"[pdn FAIL] {_e}", file=__import__("sys").stderr)
            _ts["pdn"] = round(_t.time() - _m, 1)
        _ts["total"] = round(_t.time() - _t0, 1)
        return jsonify({"loc": loc, "findings": findings, "n_candidates": len(cands),
                        "judged": len(judge_idx),
                        "mapped_judged": sum(1 for c in cands if c.get("mapped", True)), "timing": _ts})
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _judge(cls: str, code: str) -> dict:
    try:
        r = httpx.post(f"{EXECUTOR_URL}/executor", json={"class": cls, "code": code}, timeout=120)
        return r.json()
    except Exception:
        return {"exploitable": False, "chain": ""}


def _judge_batch(items: list) -> list:
    """Пакетный суд всех mapped-кандидатов за один вызов /executor_batch (батч-форвард на GPU).
    Фолбэк на серийный /executor, если батч-эндпоинт недоступен/ошибся."""
    if not items:
        return []
    try:
        r = httpx.post(f"{EXECUTOR_URL}/executor_batch", json={"items": items}, timeout=1200)
        r.raise_for_status()
        res = r.json().get("results", [])
        if len(res) == len(items):
            return res
    except Exception:
        pass
    return [_judge(it["class"], it["code"]) for it in items]   # фолбэк: по одному


def _triage_batch(items: list) -> list:
    """СТАДИЯ-1: дешёвый binary+confidence на всех. Фолбэк — /executor_batch (rich), если triage недоступен."""
    if not items:
        return []
    try:
        r = httpx.post(f"{EXECUTOR_URL}/executor_triage_batch", json={"items": items}, timeout=900)
        r.raise_for_status()
        res = r.json().get("results", [])
        if len(res) == len(items):
            return res
    except Exception:
        pass
    return _judge_batch(items)   # фолбэк: сразу rich (старое поведение)


def _cloc(path: str) -> int:
    total = 0
    for root, _, files in os.walk(path):
        if "/.git" in root:
            continue
        for f in files:
            if f.rsplit(".", 1)[-1] in ("py", "js", "ts", "tsx", "jsx", "go", "rb", "java", "php"):
                try:
                    with open(os.path.join(root, f), "r", errors="ignore") as fh:
                        total += sum(1 for _ in fh)
                except Exception:
                    pass
    return total


@app.post("/scan-file")
def scan_file():
    """Fast-path одного файла/diff для CLI · IDE · Claude Code hook · CI.
    {code, filename, deep} → детекторы (Гончая-surface + классик + сканеры), БЕЗ тяжёлого судьи (fast, ~секунды).
    deep=true → + Экзекьютер-подтверждение эксплуатируемости (медленнее, но precision). Возвращает {file,line,cls}."""
    import time as _t, shutil as _sh
    d = request.get_json(force=True) or {}
    code = d.get("code") or ""
    fname = os.path.basename((d.get("filename") or "snippet.py").replace("..", "_"))
    deep = bool(d.get("deep"))
    if not code.strip():
        return jsonify({"error": "code required"}), 422
    t0 = _t.time()
    tmp = tempfile.mkdtemp(prefix="rtfile_")
    try:
        with open(os.path.join(tmp, fname), "w", encoding="utf-8") as f:
            f.write(code)
        import full_gate as fg
        cands = fg.full_gate(tmp, codeql=False)                 # детекторный слой = fast-path
        if deep and cands:                                      # опц. подтверждение судьёй
            ex_url = os.environ.get("EXECUTOR_URL", "http://127.0.0.1:8904") + "/executor"
            for c in cands:
                if not c.get("mapped", True):
                    continue
                try:
                    r = fg._post_json(ex_url, {"class": c["cls"], "code": (c.get("code") or "")[:11000]})
                    c["confirmed"] = bool(r.get("exploitable"))
                except Exception:
                    c["confirmed"] = None
        findings = [{"cls": c.get("cls"), "line": c.get("line"), "gate": c.get("gate"),
                     "confirmed": c.get("confirmed"), "code": (c.get("code") or "")[:300]} for c in cands]
        return jsonify({"file": fname, "n": len(findings), "findings": findings,
                        "mode": "deep" if deep else "fast", "elapsed_sec": round(_t.time() - t0, 2)})
    finally:
        _sh.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    # bind по умолчанию 127.0.0.1 (no-ingress, как раньше). В изолированной docker-compose сети
    # выставь SCAN_HOST=0.0.0.0 — тогда Prometheus-сайдкар может скрести /metrics (наружу порт НЕ публикуем).
    app.run(host=os.environ.get("SCAN_HOST", "127.0.0.1"), port=int(os.environ.get("SCAN_PORT", 8910)))
