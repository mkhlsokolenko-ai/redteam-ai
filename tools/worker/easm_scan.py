#!/usr/bin/env python3
"""👁 АРГУС / EASM — клиентский скан внешней поверхности (неразрушающий, по авторизованному домену).
Движок: ProjectDiscovery subfinder → httpx → nuclei (MIT). Обвязка наша: нормализация + РЕДАКЦИЯ
секретов ([REDACTED:type:sha8]) + маппинг в наши severity. RoE-гейт — на стороне backend (authorized).
Вызывается serve_scan /easm. Зависимости: /usr/local/bin/{subfinder,httpx,nuclei} + nuclei-templates."""
import hashlib
import json
import os
import re
import subprocess

SUBFINDER = os.environ.get("SUBFINDER_BIN", "/usr/local/bin/subfinder")
HTTPX = os.environ.get("HTTPX_BIN", "/usr/local/bin/httpx")
NUCLEI = os.environ.get("NUCLEI_BIN", "/usr/local/bin/nuclei")
AMASS = os.environ.get("AMASS_BIN", "/usr/local/bin/amass")   # глубокий discovery (Apache-2.0), опц.
MAX_SUBS = int(os.environ.get("EASM_MAX_SUBS", "40"))
MAX_HOSTS = int(os.environ.get("EASM_MAX_HOSTS", "60"))


def _discover(domain: str, deep: bool) -> list:
    """Сабдомены: subfinder (быстро, пассивно) ИЛИ Amass (глубоко — активка + ASN/netblock + больше
    источников, «теневое ИТ»). deep=True → Amass, иначе subfinder."""
    if deep and os.path.exists(AMASS):
        out = _run([AMASS, "enum", "-passive", "-d", domain, "-silent", "-timeout", "8"], timeout=600)
        subs = [l.strip() for l in out.splitlines() if l.strip() and domain in l]
        if subs:
            return subs
    return [l.strip() for l in _run([SUBFINDER, "-d", domain, "-silent", "-timeout", "20"], timeout=120).splitlines() if l.strip()]

# редакция секретов в evidence (nuclei может вернуть содержимое /.env, ключи и т.п.)
_SECRET_RE = re.compile(
    r"(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|xox[baprs]-[A-Za-z0-9-]+|sk-[A-Za-z0-9]{20,}|"
    r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|"
    r"AIza[0-9A-Za-z_-]{35}|-----BEGIN [A-Z ]*PRIVATE KEY-----|"
    r"(api[_-]?key|secret|token|password|passwd|service_role)\s*[=:]\s*['\"]?[A-Za-z0-9/+._-]{12,})",
    re.IGNORECASE)


def _redact(text: str) -> str:
    if not text:
        return ""
    def rep(m):
        v = m.group(0)
        return f"[REDACTED:secret:{hashlib.sha256(v.encode()).hexdigest()[:8]}]"
    return _SECRET_RE.sub(rep, text)[:400]


# L2a — AI-native: паттерны share/публичных роутов (AI-приложения) + noindex-аудит (OWASP LLM08)
_SHARE_PATHS = ["/share", "/s", "/c", "/p", "/d", "/pub", "/public", "/chat", "/conversation",
                "/embed", "/report", "/reports", "/doc", "/docs/share"]
_ROBOTS_META = re.compile(r"<meta[^>]+name=[\"']robots[\"'][^>]*noindex", re.IGNORECASE)


def _noindex_present(headers, body: str) -> bool:
    """noindex через X-Robots-Tag ИЛИ meta-robots → страница не пойдёт в индекс."""
    if "noindex" in (headers.get("x-robots-tag", "") or "").lower():
        return True
    return bool(_ROBOTS_META.search(body[:20000]))


def _ainative_audit(host_urls: list) -> list:
    """L2a: находит публичные/share-роуты, отдающие контент БЕЗ noindex → риск индексации UGC (LLM08).
    Это AI-native сигнал, которого нет у nuclei: не «файл экспонирован», а «пользовательский контент
    закрауливается поисковиками/AI»."""
    try:
        import httpx as _hx
    except Exception:
        return []
    out = []
    for base in host_urls[:8]:
        base = base.rstrip("/")
        try:
            rb = _hx.get(base + "/robots.txt", timeout=6, verify=False)
            robots = rb.text.lower() if rb.status_code == 200 else ""
        except Exception:
            robots = ""
        # корневая страница — эталон SPA-shell (чтобы не флагать catch-all роутинг)
        try:
            root = _hx.get(base + "/", timeout=6, follow_redirects=True, verify=False)
            root_len, root_head = len(root.text or ""), (root.text or "")[:600]
        except Exception:
            root_len, root_head = 0, ""
        for p in _SHARE_PATHS:
            url = base + p
            try:
                r = _hx.get(url, timeout=6, follow_redirects=True, verify=False)
            except Exception:
                continue
            body = r.text or ""
            if r.status_code != 200 or len(body) < 250:
                continue
            # SPA catch-all: тот же shell что и корень (±10% и совпадает начало) → не реальный роут
            if root_len and abs(len(body) - root_len) < root_len * 0.1 and body[:600] == root_head:
                continue
            blocked_robots = ("disallow: " + p.lower()) in robots or ("disallow: /" == robots.strip()[:11])
            if _noindex_present(r.headers, body) or blocked_robots:
                continue
            # L2c — moat: судья классифицирует, ЧУВСТВИТЕЛЕН ли отдаваемый контент (не просто «роут открыт»)
            v = _classify(url, body)
            sensitive = bool(v.get("sensitive"))
            sev = v.get("severity", "medium") if sensitive else "medium"
            if sensitive and sev == "low":
                sev = "medium"
            title = ("Публичный роут отдаёт ЧУВСТВИТЕЛЬНЫЙ контент без noindex — утечка UGC (OWASP LLM08)"
                     if sensitive else
                     "Публичный роут отдаёт контент без noindex — риск индексации UGC (OWASP LLM08)")
            out.append({
                "kind": "c5_public_share_noindex",
                "severity": sev,
                "title": title,
                "url": url,
                "evidence": _redact(v.get("reason") or f"нет noindex/robots-disallow; контент {len(body)}Б"),
                "tags": ["LLM08", "C5", "ai-native", "noindex"] + ([v.get("kind")] if sensitive and v.get("kind") not in (None, "none") else []),
            })
    return out


# L2b — доркинг: искать в поисковом индексе УЖЕ утёкшее про домен (share-ссылки, AI-чаты, секреты).
# Мульти-провайдер: Serper.dev / Brave / Google CSE — что задано в env, то и используется.
_SERPER_KEY = os.environ.get("SERPER_KEY", "")
_BRAVE_KEY = os.environ.get("BRAVE_KEY", "")
_CSE_KEY = os.environ.get("GOOGLE_CSE_KEY", "")
_CSE_CX = os.environ.get("GOOGLE_CSE_CX", "")
_DORK_ON = bool(_SERPER_KEY or _BRAVE_KEY or (_CSE_KEY and _CSE_CX))


def _dork(query: str, num: int = 5) -> list:
    try:
        import httpx as _hx
        if _SERPER_KEY:                                    # Serper.dev — проще всего (1 POST, Google-выдача)
            r = _hx.post("https://google.serper.dev/search", json={"q": query, "num": num},
                         headers={"X-API-KEY": _SERPER_KEY, "Content-Type": "application/json"}, timeout=15)
            return [{"link": i.get("link", ""), "title": i.get("title", ""), "snippet": i.get("snippet", "")}
                    for i in (r.json().get("organic") or [])]
        if _BRAVE_KEY:                                     # Brave Search API
            r = _hx.get("https://api.search.brave.com/res/v1/web/search", params={"q": query, "count": num},
                        headers={"X-Subscription-Token": _BRAVE_KEY, "Accept": "application/json"}, timeout=15)
            return [{"link": i.get("url", ""), "title": i.get("title", ""), "snippet": i.get("description", "")}
                    for i in ((r.json().get("web") or {}).get("results") or [])]
        if _CSE_KEY and _CSE_CX:                           # Google Custom Search JSON
            r = _hx.get("https://www.googleapis.com/customsearch/v1",
                        params={"key": _CSE_KEY, "cx": _CSE_CX, "q": query, "num": num}, timeout=15)
            return [{"link": i.get("link", ""), "title": i.get("title", ""), "snippet": i.get("snippet", "")}
                    for i in (r.json().get("items") or [])]
    except Exception:
        pass
    return []


def _dork_audit(domain: str) -> list:
    """L2b: доркинг индексир. утечек про домен → L2c-судья классифицирует чувствительность (LLM08)."""
    if not _DORK_ON:
        return []
    queries = [
        f"site:{domain} inurl:share OR inurl:/c/ OR inurl:/p/",
        f'"{domain}" (inurl:chatgpt.com/share OR inurl:poe.com OR inurl:claude.ai OR inurl:/share/)',
        f'"{domain}" (site:pastebin.com OR site:gist.github.com OR site:jsfiddle.net) (api_key OR secret OR token OR password)',
    ]
    out, seen = [], set()
    for q in queries:
        for hit in _dork(q, num=5):
            link = hit.get("link", "")
            if not link or link in seen:
                continue
            seen.add(link)
            v = _classify(link, (hit.get("title", "") + " " + hit.get("snippet", ""))[:2000])
            if v.get("sensitive"):
                out.append({"kind": "llm08_indexed_leak", "severity": v.get("severity", "medium"),
                            "title": "Индексированная утечка про домен в поиске (OWASP LLM08)",
                            "url": link, "evidence": _redact(v.get("reason") or hit.get("snippet", "")),
                            "tags": ["LLM08", "ai-native", "dork"] + ([v.get("kind")] if v.get("kind") not in (None, "none") else [])})
    return out


def _sev_map(nuclei_sev: str) -> str:
    return {"critical": "critical", "high": "high", "medium": "medium",
            "low": "low", "info": "low", "unknown": "low"}.get((nuclei_sev or "").lower(), "low")


_EXECUTOR = os.environ.get("EXECUTOR_URL", "http://127.0.0.1:8904")


def _classify(url: str, text: str) -> dict:
    """L2c: судья-Мистраль классифицирует чувствительность публичного контента (moat-мозг)."""
    try:
        import httpx as _hx
        r = _hx.post(_EXECUTOR + "/classify", json={"url": url, "text": (text or "")[:6000]}, timeout=40)
        return r.json()
    except Exception:
        return {"sensitive": False, "severity": "low", "kind": "none", "reason": ""}


def _group_findings(findings: list) -> list:
    """Схлопнуть повторяющиеся находки одного template на одном хосте (шум nuclei: missing-headers и пр.)."""
    from collections import OrderedDict
    groups = OrderedDict()
    for f in findings:
        host = re.sub(r"^(https?://[^/]+).*", r"\1", f.get("url", "") or "")
        groups.setdefault((f.get("kind"), host), []).append(f)
    out = []
    for (kind, host), fs in groups.items():
        if len(fs) <= 1:
            out.append(fs[0]); continue
        base = dict(fs[0])
        base["title"] = f"{fs[0].get('title', kind)} ×{len(fs)}"
        base["url"] = host or base.get("url", "")
        evs = [x.get("evidence", "") for x in fs if x.get("evidence")]
        if evs:
            base["evidence"] = _redact("; ".join(dict.fromkeys(evs)))
        out.append(base)
    return out


def _run(cmd, inp=None, timeout=300):
    try:
        r = subprocess.run(cmd, input=inp, capture_output=True, text=True, timeout=timeout)
        return r.stdout or ""
    except Exception:
        return ""


def scan_domain(domain: str, deep: bool = False) -> dict:
    """domain → {domain, hosts:[...], findings:[{kind,severity,title,url,evidence,tags}]}. Неразрушающий.
    deep=True → Amass глубокий discovery (ASN/netblock/активка), иначе subfinder (быстро)."""
    domain = (domain or "").strip().lower().lstrip("*.")
    if not re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", domain):
        return {"domain": domain, "error": "bad domain", "hosts": [], "findings": []}

    # 1) discovery: сабдомены (subfinder | Amass-deep)
    subs = _discover(domain, deep)
    targets = [domain] + subs[:MAX_SUBS]

    # 2) httpx → живые хосты (+ тех/тайтл/статус)
    hosts = []
    hx = _run([HTTPX, "-silent", "-json", "-status-code", "-title", "-tech-detect", "-no-color",
               "-timeout", "8", "-retries", "1"], inp="\n".join(targets), timeout=180)
    live_urls = []
    for line in hx.splitlines():
        try:
            h = json.loads(line)
        except Exception:
            continue
        url = h.get("url", "")
        if not url:
            continue
        live_urls.append(url)
        hosts.append({"url": url, "status": h.get("status_code"), "title": (h.get("title") or "")[:120],
                      "tech": h.get("tech") or []})
        if len(live_urls) >= MAX_HOSTS:
            break

    findings = []
    # 3) nuclei → экспозиции/мисконфиги/панели на живых URL
    if live_urls:
        nu = _run([NUCLEI, "-silent", "-jsonl", "-no-color", "-rate-limit", "40", "-timeout", "8",
                   "-tags", "exposure,exposures,misconfig,misconfiguration,exposed-panel,exposed-panels",
                   "-etags", "dos,intrusive,fuzz"], inp="\n".join(live_urls), timeout=420)
        for line in nu.splitlines():
            try:
                f = json.loads(line)
            except Exception:
                continue
            info = f.get("info", {})
            ev = f.get("extracted-results") or f.get("matched-at") or f.get("matcher-name") or ""
            if isinstance(ev, list):
                ev = ", ".join(str(x) for x in ev)
            findings.append({
                "kind": f.get("template-id", "nuclei"),
                "severity": _sev_map(info.get("severity")),
                "title": info.get("name") or f.get("template-id", ""),
                "url": f.get("matched-at") or f.get("host", ""),
                "evidence": _redact(str(ev)),
                "tags": info.get("tags") or [],
            })

    # L2a — AI-native: аудит share/публичных роутов на noindex (OWASP LLM08, наш moat)
    try:
        findings += _ainative_audit(live_urls)
    except Exception:
        pass

    # L2b — доркинг: уже индексированные утечки про домен (share-ссылки/AI-чаты/секреты) → судья
    try:
        findings += _dork_audit(domain)
    except Exception:
        pass

    findings = _group_findings(findings)   # схлопнуть шум (nuclei даёт строку на каждый заголовок)
    return {"domain": domain, "n_subs": len(subs), "n_hosts": len(hosts),
            "hosts": hosts, "findings": findings}


if __name__ == "__main__":
    import sys
    print(json.dumps(scan_domain(sys.argv[1] if len(sys.argv) > 1 else "red-team.tech"), ensure_ascii=False, indent=2)[:3000])
