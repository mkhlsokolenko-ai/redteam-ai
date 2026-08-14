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


def _sev_map(nuclei_sev: str) -> str:
    return {"critical": "critical", "high": "high", "medium": "medium",
            "low": "low", "info": "low", "unknown": "low"}.get((nuclei_sev or "").lower(), "low")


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

    # доп-эвристика: секрет в теле корневой страницы (httpx не тянет тело — отдельная лёгкая проба топ-URL)
    return {"domain": domain, "n_subs": len(subs), "n_hosts": len(hosts),
            "hosts": hosts, "findings": findings}


if __name__ == "__main__":
    import sys
    print(json.dumps(scan_domain(sys.argv[1] if len(sys.argv) > 1 else "red-team.tech"), ensure_ascii=False, indent=2)[:3000])
