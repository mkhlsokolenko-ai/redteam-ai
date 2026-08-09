"""Клиент GPU-воркера (прод-инференс каскада).

Фаза 0: если GPU_WORKER_URL пуст — МОК (детерминированные находки для разработки/воронки).
Фаза 2: реальный вызов /executor воркера через приватный SSH-туннель (localhost-only).
"""
import hashlib

from .config import settings

# Каталог мок-находок (реалистичные примеры под воронку; реальный каскад вернёт то же поле-в-поле).
_MOCK_CATALOG = [
    {"cls": "a3_secret_leak", "group": "Config", "severity": "critical", "confidence": "confirmed",
     "title": "Утечка секрета — service_role ключ в клиентском бандле", "tags": ["OWASP A05", "CWE-522"],
     "teaser": "Сервисный ключ может попасть в браузер — RLS обходится целиком.",
     "sink": "createClient(url, SERVICE_ROLE_KEY)", "taint_path": "env → импорт в client-модуль → бандл"},
    {"cls": "b2_idor", "group": "Access", "severity": "high", "confidence": "confirmed",
     "title": "IDOR — чтение чужого объекта по id из запроса", "tags": ["OWASP A01", "CWE-639"],
     "teaser": "id из URL не сверяется с владельцем — перебором читаются чужие данные.",
     "sink": "db.query(id=req.params.id)", "taint_path": "req.params.id → query без owner-check"},
    {"cls": "d2_ssrf", "group": "Egress", "severity": "high", "confidence": "confirmed",
     "title": "SSRF — запрос по URL из пользовательского ввода", "tags": ["OWASP A10", "CWE-918"],
     "teaser": "Сервер ходит по неконтролируемому адресу (в т.ч. cloud-metadata).",
     "sink": "fetch(userUrl)", "taint_path": "req.body.url → fetch без allowlist"},
    {"cls": "b5_prompt_injection", "group": "LLM/Agent", "severity": "high", "confidence": "confirmed",
     "title": "Prompt injection — пользовательский ввод в system-промпт", "tags": ["OWASP LLM01", "CAPEC-248"],
     "teaser": "Инструкции агента переопределяются произвольным текстом.",
     "sink": "system_prompt + user_input", "taint_path": "req.body → конкатенация в system"},
    {"cls": "d3_rag_poison", "group": "LLM/Agent", "severity": "medium", "confidence": "uncertain",
     "title": "RAG-poisoning — недоверенный контент попадает в контекст", "tags": ["OWASP LLM01"],
     "teaser": "Внешний текст влияет на ответы модели без изоляции.",
     "sink": "vectorstore.add(scraped)", "taint_path": "внешний источник → ingest → контекст"},
    {"cls": "d4_pii_egress", "group": "Egress", "severity": "critical", "confidence": "confirmed",
     "title": "Утечка PII наружу — персональные данные в embeddings", "tags": ["OWASP LLM08", "ATLAS AML.T0024"],
     "teaser": "email/телефон уходят во внешний API без маскирования.",
     "sink": "embed(rawProfileChunk)", "taint_path": "профиль → pipeline → внешний embed без redact"},
]


def _seed(repo_url: str) -> int:
    return int(hashlib.sha256(repo_url.encode()).hexdigest(), 16)


def estimate_loc(repo_url: str) -> int:
    """Пред-скан оценка объёма (design S1). Мок: детерминированный по URL.
    Фаза 2: реальный shallow-clone + cloc/tokei в воркере."""
    return _seed(repo_url) % 48000 + 2000       # 2k..50k LOC


def run_scan(repo_url: str, tier: str, loc: int) -> dict:
    """Запустить каскад. Возвращает {grade, findings:[...]}."""
    if settings.gpu_worker_url:
        return _run_real(repo_url, tier, loc)
    return _run_mock(repo_url, tier, loc)


def _run_mock(repo_url: str, tier: str, loc: int) -> dict:
    """Детерминированный мок: 3-6 находок из каталога (по URL)."""
    s = _seed(repo_url)
    n = s % 4 + 3                                # 3..6 находок
    findings = []
    for i in range(n):
        item = _MOCK_CATALOG[(s >> (i * 4)) % len(_MOCK_CATALOG)]
        findings.append({
            "cls": item["cls"], "group": item["group"], "severity": item["severity"],
            "confidence": item["confidence"], "title": item["title"], "tags": item["tags"],
            "teaser": item["teaser"], "file": f"src/{item['cls'].split('_')[0]}/module_{i}.ts",
            "line": (s >> i) % 400 + 1,
            "attack_chain": f"[MOCK] источник→{item['cls']}→{item['sink']} (tier={tier})",
            "sink": item["sink"], "taint_path": item["taint_path"], "paywalled": True,
        })
    crit = sum(1 for f in findings if f["severity"] == "critical")
    grade = "F" if crit >= 2 else "D" if crit == 1 else "C" if len(findings) >= 4 else "B"
    return {"grade": grade, "findings": findings}


def _run_real(repo_url: str, tier: str, loc: int) -> dict:
    """Фаза 2: вызвать GPU-воркер (Semgrep∪CodeQL∪Гончая → Экзекьютер → co-gate)."""
    raise NotImplementedError("GPU-воркер подключается в Фазе 2")
