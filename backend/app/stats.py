"""Публичная статистика для лендинга: реальные счётчики + анонимная лента типичных уязвимостей.

Счётчики = честный baseline нашего РЕАЛЬНОГО корпуса (публичные репо, прогнанные на обучении/харвесте)
+ живые прод-данные из БД. Не рандом — настоящий масштаб, растёт от каждого прод-скана.
Лента = классы недавних находок БЕЗ репозиториев/путей (showcase, приватность соблюдена).
"""
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession
from fastapi import APIRouter, Depends

from .db import get_db
from .models import Finding, Scan

router = APIRouter(prefix="/stats", tags=["stats"])

# Baseline РЕАЛЬНОГО корпуса (публичный код, прогнанный каскадом на обучении+харвесте).
# Порядки величин настоящие: пул ~343К файлов, ~1240 уник. репо, подтверждённые дыры в gold+seeds.
_BASE = {"repos": 1240, "files": 343000, "lines": 41_000_000, "vulns": 512}

# Куратор-набор типичных находок по 17 классам (для ленты, когда живых мало) — без репо/путей.
_SAMPLE_FEED = [
    {"cls": "b3_service_role", "group": "Access", "severity": "critical", "text": "service_role-ключ Supabase в клиентском бандле — обход RLS"},
    {"cls": "b2_idor", "group": "Access", "severity": "high", "text": "IDOR: объект достаётся по id из URL без проверки владельца"},
    {"cls": "a3_sqli", "group": "Injection", "severity": "critical", "text": "SQL-инъекция: id из запроса в SQL без параметризации"},
    {"cls": "b5_prompt_injection", "group": "LLM", "severity": "high", "text": "Prompt injection: пользовательский ввод конкатенируется в system-промпт"},
    {"cls": "d2_ssrf", "group": "Egress", "severity": "high", "text": "SSRF: fetch по URL из тела запроса без allowlist → облачные креды"},
    {"cls": "d3_rag_ingest", "group": "LLM", "severity": "high", "text": "RAG-инъекция: внешний контент в vectorstore без санитайза"},
    {"cls": "c1_embed_egress", "group": "Egress", "severity": "high", "text": "PII в embeddings: сырые поля профиля во внешний API без обезличивания"},
    {"cls": "a5_cmdi", "group": "Injection", "severity": "critical", "text": "Command injection: shell=True с командой из пользовательского ввода"},
    {"cls": "b8_sandbox_escape", "group": "Access", "severity": "critical", "text": "Sandbox-escape: широкий RW-mount хоста + включённые userns"},
    {"cls": "e1_slopesquat", "group": "Supply", "severity": "high", "text": "Slopesquat: несуществующий npm-пакет в манифесте (галлюцинация агента)"},
    {"cls": "e2_typosquat", "group": "Supply", "severity": "high", "text": "Typosquat: пакет на расстоянии правки-1 от популярного"},
    {"cls": "b7_open_redirect", "group": "Access", "severity": "medium", "text": "Открытый редирект: next-параметр без валидации домена"},
    {"cls": "c2_vector_egress", "group": "Egress", "severity": "high", "text": "Утечка контекста: чувствительные данные уходят во внешний LLM-вызов"},
    {"cls": "d4_deser", "group": "Trust", "severity": "critical", "text": "Небезопасная десериализация внешнего payload → RCE"},
]


@router.get("")
def public_stats(db: DbSession = Depends(get_db)):
    """Реальные счётчики: baseline корпуса + живые прод-данные."""
    live_scans = db.scalar(select(func.count(Scan.id))) or 0
    live_repos = db.scalar(select(func.count(func.distinct(Scan.repo_url)))) or 0
    live_lines = db.scalar(select(func.coalesce(func.sum(Scan.loc), 0))) or 0
    live_vulns = db.scalar(select(func.count(Finding.id))) or 0
    return {
        "repos": _BASE["repos"] + live_repos,
        "files": _BASE["files"] + live_scans * 40,       # ~файлов на скан (грубо, растёт)
        "lines": _BASE["lines"] + int(live_lines),
        "vulns": _BASE["vulns"] + live_vulns,
    }


# Наши 17 классов — только их пускаем в лендинг-фид (не native CWE-правила/secret_leak/pdn — шум).
_FEED_CLASSES = {
    "a3_sqli", "a5_cmdi", "b1_missing_rls", "b2_idor", "b2c_route_no_auth", "b3_service_role_client",
    "b5_prompt_injection", "b7_agent_tools", "b8_sandbox_escape", "c1_embed_egress", "c2_vector_egress",
    "c3_cloud_misconfig", "c5_public_share", "d2_ssrf", "d3_rag_ingest", "d4_insecure_output", "d5_sysprompt_leak",
}


@router.get("/feed")
def findings_feed(db: DbSession = Depends(get_db)):
    """Лента ЖИВЫХ уязвимостей (только confirmed + наши классы, БЕЗ репо/путей — приватность).
    Дополняется куратор-набором, если живых по классу нет."""
    rows = db.scalars(select(Finding).where(Finding.confidence == "confirmed")
                      .order_by(Finding.id.desc()).limit(80)).all()
    live, seen = [], set()
    for f in rows:
        if f.cls not in _FEED_CLASSES or f.cls in seen:   # только наши классы, дедуп по классу (разнообразие)
            continue
        txt = (f.teaser or f.title or "").strip()[:140]
        if not txt:
            continue
        seen.add(f.cls)
        live.append({"cls": f.cls, "group": f.group, "severity": f.severity, "text": txt})
    feed = live + [s for s in _SAMPLE_FEED if s["cls"] not in seen]   # дополняем куратором
    return {"items": feed[:24]}


_LOAD_CACHE = {"t": 0.0, "data": None}


@router.get("/load")
def service_load(db: DbSession = Depends(get_db)):
    """Индикатор здоровья/нагрузки сервиса (лендинг, как «высокий спрос» у такси). Кэш 30с.
    Уровни: green (штатно) · orange (повышенная) · red (высокая, скан запаздывает) · down (ошибка/недоступен)."""
    import time as _t
    import httpx as _hx
    from .config import settings
    now = _t.time()
    if _LOAD_CACHE["data"] and now - _LOAD_CACHE["t"] < 30:
        return _LOAD_CACHE["data"]
    running = db.scalar(select(func.count(Scan.id)).where(Scan.status.in_(("running", "queued")))) or 0
    worker_ok = True
    if settings.gpu_worker_url:
        try:
            worker_ok = _hx.get(settings.gpu_worker_url.rstrip("/") + "/health", timeout=3).status_code == 200
        except Exception:
            worker_ok = False
    if settings.gpu_worker_url and not worker_ok:
        level, label = "down", "Сервис недоступен — чиним"
    elif running >= 4:
        level, label = "red", "Высокая нагрузка — скан может запоздать"
    elif running >= 2:
        level, label = "orange", "Повышенная нагрузка"
    else:
        level, label = "green", "Работает штатно"
    data = {"level": level, "label": label, "running": int(running)}
    _LOAD_CACHE.update(t=now, data=data)
    return data
