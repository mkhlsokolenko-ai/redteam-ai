"""Сканы: pre-scan оценка объёма → гейт баланса → запуск каскада → находки (design S1→S2→S3).

Фаза 0: каскад = мок (gpu_client). Очередь Redis/worker — Фаза 1; сейчас синхронно.
"""
import concurrent.futures
import html as _html
import math
import os

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from . import gpu_client, ledger, ratelimit
from .auth import current_user, optional_user, user_by_api_key
from .config import settings
from .db import get_db
from .models import Finding, Scan, User, utcnow

router = APIRouter(prefix="/scans", tags=["scans"])

# Версия боевого пайплайна. Бампать при изменении детекторов/судьи → кеш не отдаёт старые результаты.
# v3 = Гончая(ai-native)+Gemma(классика) детекторы + богатый Экзекьютер (вектор+PoC+fix-промпт), 11.08.
PIPELINE_VERSION = "v4-ctx2-pdn"   # Контекст 2.0 + 2-стадийный судья + ПДн + анти-шум → инвалидируем кэш


def scan_cost_kopecks(loc: int, tier: str = "thorough") -> int:
    """Тариф по объёму и тиру.
    Быстрый: 1₽/500 строк, мин 50₽. Тщательный: 3₽/500 до 100K, 1.5₽/500 выше (объёмный дисконт), мин 150₽."""
    if tier == "fast":
        cost = math.ceil(loc / 500) * settings.price_kopecks_per_500loc_fast
        return max(settings.min_fast_kopecks, cost)
    thr = settings.thorough_discount_threshold_loc
    if loc <= thr:
        cost = math.ceil(loc / 500) * settings.price_kopecks_per_500loc_thorough
    else:
        cost = ((thr // 500) * settings.price_kopecks_per_500loc_thorough
                + math.ceil((loc - thr) / 500) * settings.price_kopecks_per_500loc_thorough_hi)
    return max(settings.min_scan_kopecks, cost)


def estimate_eta_sec(loc: int, tier: str = "thorough") -> int:
    """Оценка времени скана по объёму (эмпирика: mira 200 LOC→114с fast, redteam-ai 73k LOC→310с fast+cap).
    Растёт с LOC, но плоско на огромных репо (кап чанков RECALL_MAX_CHUNKS)."""
    base = 100 + min(loc, 90000) * 0.0028          # фикс.оверхед (clone/semgrep/warmup/латентность) + рост
    if tier == "thorough":
        base *= 1.3
    return int(min(base, 420))


def eta_human(sec: int) -> str:
    m = sec / 60
    if m < 1.5:
        return "~1 мин"
    return f"~{round(m)} мин"


class ScanRequest(BaseModel):
    repo_url: str
    tier: str = "fast"

    @field_validator("tier")
    @classmethod
    def _tier(cls, v: str) -> str:
        if v not in ("fast", "thorough"):
            raise ValueError("tier: fast | thorough")
        return v

    @field_validator("repo_url")
    @classmethod
    def _repo(cls, v: str) -> str:
        if not (v.startswith("http://") or v.startswith("https://")):
            raise ValueError("repo_url должен быть http(s) ссылкой")
        return v


def _provider_token(user, repo_url: str) -> str | None:
    """Токен под провайдера repo_url: gitlab.com → gitlab_token, иначе github_token (клон приватных)."""
    if user is None:
        return None
    if (repo_url or "").strip().startswith("https://gitlab.com/"):
        return getattr(user, "gitlab_token", None)
    return user.github_token


def _demo_finding(f: dict, free: bool = False) -> dict:
    """Находка демо-скана. Цепочка-улика (taint_path/sink/why) — всегда (наживка пейвола);
    фикс (poc/diff/промпт) — только у первой бесплатной, остальным под пейволом."""
    d = {k: f[k] for k in ("cls", "group", "severity", "confidence", "title", "tags", "teaser", "file", "line")}
    d |= {k: f.get(k) for k in ("sink", "taint_path", "attack_chain", "why")}   # evidence всем
    if free:
        d |= {k: f[k] for k in ("poc", "fixCode", "fixPrompt")}
        d["paywalled"] = False
    else:
        d["paywalled"] = True
    return d


@router.post("/demo")
def demo_scan(body: ScanRequest, db: DbSession = Depends(get_db), user: User = Depends(current_user)):
    """Бесплатный демо-скан: ТОЛЬКО после регистрации и ОДИН раз на аккаунт (иначе перезаходят и
    сканят бесплатно). Только небольшие репо (≤ demo_max_chars). Первый фикс открыт, остальные — пейвол."""
    if user.demo_used:
        raise HTTPException(status_code=402, detail={
            "error": "demo_used",
            "message": "Бесплатный демо-скан уже использован. Пополните баланс — быстрый скан от 50 ₽."})
    loc = gpu_client.estimate_loc(body.repo_url, _provider_token(user, body.repo_url))
    if loc > settings.demo_max_loc:
        raise HTTPException(status_code=402, detail={
            "error": "too_big", "loc": loc, "limit_loc": settings.demo_max_loc,
            "message": f"Репозиторий большой (~{loc:,} строк, лимит бесплатного демо — {settings.demo_max_loc:,} строк). "
                       f"Для полного скана войдите и пополните баланс — от 50 ₽."})
    try:
        result = gpu_client.run_scan(body.repo_url, "fast", loc, _provider_token(user, body.repo_url))   # демо всегда быстрый тир
    except gpu_client.ScanError as e:
        print(f"[demo scan failed] {body.repo_url}: {e}")
        raise HTTPException(status_code=502, detail={"error": "scan_failed", "message": e.user_message})
    except Exception as e:
        print(f"[demo scan failed] {body.repo_url}: {e}")
        raise HTTPException(status_code=502, detail={
            "error": "scan_failed",
            "message": "Не удалось просканировать репозиторий. Проверьте, что это публичный GitHub-репозиторий."})
    user.demo_used = True                        # фиксируем: бесплатное демо израсходовано
    db.commit()
    findings = [_demo_finding(f, free=(i == 0)) for i, f in enumerate(result["findings"])]
    sev_count = {s: sum(1 for f in findings if f["severity"] == s) for s in ("critical", "high", "medium", "low")}
    conf_count = {c: sum(1 for f in findings if f["confidence"] == c) for c in ("confirmed", "uncertain", "static")}
    return {
        "repo_url": body.repo_url, "loc": loc, "tier": "fast", "grade": result["grade"],
        "findings": findings, "summary": {"severity": sev_count, "confidence": conf_count, "total": len(findings)},
    }


class FileScanRequest(BaseModel):
    code: str = Field(min_length=1, max_length=200000)
    filename: str = Field(default="snippet", max_length=200)
    deep: bool = False


@router.post("/file")
def scan_file_endpoint(body: FileScanRequest, request: Request, x_rt_key: str | None = Header(default=None),
                       db: DbSession = Depends(get_db)):
    """Скан одного файла/фрагмента (fast-path детекторы; deep=+судья) — для CLI/хука/CI/MCP.
    Без ключа — бесплатный триал с капом по строкам + rate-limit по IP (воронка/анти-абьюз).
    С API-ключом (X-RT-Key) — списание с баланса: fast 1₽/500 строк, deep 3₽/500 (лимит = баланс).
    Клиентский код уходит только на наш воркер/on-prem."""
    loc = (body.code or "").count("\n") + 1
    user = user_by_api_key(db, x_rt_key)
    cost = 0
    if user is None:
        ip = ratelimit.client_ip(request)                        # анти-абьюз бесплатного триала
        if not ratelimit.allow(f"rl:scanfile:{ip}", settings.file_scan_free_rl_max, 3600):
            raise HTTPException(status_code=429, detail={"error": "rate_limited",
                "message": "Слишком много бесплатных сканов с этого IP за час. "
                           "Получите API-ключ в кабинете (Профиль → API-ключи) или попробуйте позже."})
        if loc > settings.file_scan_free_max_loc:
            raise HTTPException(status_code=402, detail={"error": "key_required", "loc": loc,
                "message": f"Файл {loc} строк > бесплатного лимита {settings.file_scan_free_max_loc}. "
                           f"Получите API-ключ в кабинете (Профиль → API-ключи) — скан 1₽ за 500 строк."})
    else:
        # ПРЯМОЙ per-line тариф без 50₽-минимума repo-скана: fast 1₽/500, deep 3₽/500.
        rate = settings.price_kopecks_per_500loc_thorough if body.deep else settings.price_kopecks_per_500loc_fast
        cost = math.ceil(loc / 500) * rate
        if user.balance_kopecks < cost:                          # предчек: не сканируем в долг
            raise HTTPException(status_code=402, detail={"error": "insufficient_funds",
                "message": f"Нужно {cost/100:.2f}₽ ({loc} строк), на балансе {user.balance_kopecks/100:.2f}₽. "
                           f"Пополните баланс."})
    try:
        result = gpu_client.scan_file(body.code, body.filename, body.deep)
    except Exception as e:
        print(f"[scan-file failed] {body.filename}: {e}")
        raise HTTPException(status_code=502, detail={
            "error": "scan_failed", "message": "Скан не удался — попробуйте позже."})
    if user is not None:                                         # списываем ТОЛЬКО после успешного скана
        try:
            ledger.apply(db, user, -cost, reason="cli_scan", ref=(body.filename or "")[:60])
            ledger.check_low_balance(db, user)
            db.commit()
            result["charged_kopecks"] = cost
            result["balance_kopecks"] = user.balance_kopecks
        except ledger.InsufficientFunds:
            db.rollback()                                        # гонка: баланс упал — скан уже отдан, не доначисляем
    return result


@router.post("/estimate-public")
def estimate_public(body: ScanRequest, user: User | None = Depends(optional_user)):
    """Оценка объёма и цены для экрана выбора глубины. Работает и анонимно (публичные репо),
    и для залогиненных — тогда с их GitHub-токеном, чтобы верно посчитать приватные репо
    (иначе оценка = случайный фолбэк ≠ реальному списанию → сюрприз-402)."""
    loc = gpu_client.estimate_loc(body.repo_url, user.github_token if user else None)
    return {"repo_url": body.repo_url, "loc": loc,
            "cost_fast_kopecks": scan_cost_kopecks(loc, "fast"),
            "cost_thorough_kopecks": scan_cost_kopecks(loc, "thorough"),
            "eta_fast_sec": estimate_eta_sec(loc, "fast"), "eta_fast_human": eta_human(estimate_eta_sec(loc, "fast")),
            "eta_thorough_sec": estimate_eta_sec(loc, "thorough"), "eta_thorough_human": eta_human(estimate_eta_sec(loc, "thorough")),
            "demo_eligible": loc <= settings.demo_max_loc, "demo_max_loc": settings.demo_max_loc}


@router.post("/estimate")
def estimate(body: ScanRequest, user: User = Depends(current_user)):
    """Pre-scan квота (design S1): объём → стоимость → хватает ли баланса."""
    loc = gpu_client.estimate_loc(body.repo_url, _provider_token(user, body.repo_url))
    cost = scan_cost_kopecks(loc, body.tier)
    return {
        "repo_url": body.repo_url, "loc": loc, "tier": body.tier,
        "cost_kopecks": cost, "balance_kopecks": user.balance_kopecks,
        "enough": user.balance_kopecks >= cost,
        "topup_needed_kopecks": max(0, cost - user.balance_kopecks),
        "eta_sec": estimate_eta_sec(loc, body.tier), "eta_human": eta_human(estimate_eta_sec(loc, body.tier)),
    }


# Ограничения длины строковых колонок Finding — режем на входе, чтобы «флагаем всё»
# (нативные rule-id CodeQL/семгреп как класс) никогда не ронял вставку в БД (был баг 500 на thorough).
_FINDING_FIELD_MAX = {"cls": 128, "group": 24, "severity": 8, "confidence": 16, "title": 256, "file": 512}


def _fit_finding(f: dict) -> dict:
    out = dict(f)
    for k, mx in _FINDING_FIELD_MAX.items():
        v = out.get(k)
        if isinstance(v, str) and len(v) > mx:
            out[k] = v[:mx]
    return out


def _finding_public(f: Finding) -> dict:
    """Находка для списка. Цепочка-улика (attack_chain/sink/taint_path/why) — всегда (наживка);
    фикс (poc/diff/промпт) — только когда находка открыта (не за пейволом)."""
    d = {"id": f.id, "cls": f.cls, "group": f.group, "severity": f.severity,
         "confidence": f.confidence, "title": f.title, "tags": f.tags, "teaser": f.teaser,
         "file": f.file, "line": f.line, "paywalled": f.paywalled, "status": f.status,
         "attack_chain": f.attack_chain, "sink": f.sink, "taint_path": f.taint_path, "why": f.why}
    if not f.paywalled:
        d |= {"poc": f.poc, "fixCode": f.fixCode, "fixPrompt": f.fixPrompt}
    return d


# Фоновая обработка сканов: крупные репо (60-130K строк) считаются минуты — держать HTTP нельзя
# (таймаут → 502). Запрос ставит скан в очередь и сразу возвращает id; фронт поллит статус.
# Списание — ТОЛЬКО при успехе (в джобе), на входе лишь гейтим баланс.
import logging as _logging
_log = _logging.getLogger("redteam.scans")

# max_workers=1: сериализуем сканы (один GPU-бокс, single-thread серв-скрипты → параллельные
# сканы контеншатся/флапают). Async-UX сохраняется (submit→running→поллинг). Durable-очередь (arq,
# переживает рестарт + видимая позиция) — v2, задача #16.
_SCAN_CONCURRENCY = int(os.environ.get("SCAN_CONCURRENCY", "1"))
_scan_pool = concurrent.futures.ThreadPoolExecutor(max_workers=_SCAN_CONCURRENCY, thread_name_prefix="scan")


def _enqueue_scan(scan_id: int, repo_url: str, tier: str, loc: int, github_token: str | None):
    """Durable-очередь arq (переживает рестарт backend); фолбэк на ThreadPool, если redis не настроен."""
    if settings.redis_url:
        try:
            import asyncio
            from arq import create_pool
            from arq.connections import RedisSettings

            async def _enq():
                pool = await create_pool(RedisSettings.from_dsn(settings.redis_url))
                await pool.enqueue_job("run_scan_task", scan_id, repo_url, tier, loc, github_token)
                await pool.aclose()
            asyncio.run(_enq())
            return
        except Exception:
            _log.warning("[enqueue] arq FAIL → ThreadPool fallback scan=%s", scan_id, exc_info=True)
    _scan_pool.submit(_run_scan_job, scan_id, repo_url, tier, loc, github_token)


def _notify_after_scan(db: DbSession, user: User, repo_url: str, scan: Scan, findings_raw: list, regress_on: bool = False):
    """Регресс-сторож (аддон regress) + Telegram/почта после скана (best-effort, но НЕ молча — логируем)."""
    if regress_on:
      try:
        from . import regress
        reg = regress.reconcile(db, user.id, repo_url, findings_raw)
        if reg["reintroduced"]:
            from . import emails, telegram
            try: emails.send_regress_alert(user.email, repo_url, reg["reintroduced"])
            except Exception: _log.warning("[notify] regress email FAIL user=%s repo=%s", user.id, repo_url, exc_info=True)
            try:
                repo_short = repo_url.replace("https://github.com/", "")
                telegram.notify_user(user, f"⚠️ <b>Регресс в {repo_short}</b>\n"
                                     f"Вернулись ранее закрытые уязвимости: {len(reg['reintroduced'])}. "
                                     f"Открой отчёт на red-team.tech.")
            except Exception: _log.warning("[notify] regress telegram FAIL user=%s", user.id, exc_info=True)
        # ✅ VERIFY-петля: находки, что были open и исчезли → verified fixed (рескан подтвердил фикс)
        if reg["closed"]:
            scan.verified_fixed = len(reg["closed"])
            db.commit()
            _log.info("[verify] %s: verified fixed=%d", repo_url, len(reg["closed"]))
            try:
                from . import telegram
                repo_short = repo_url.replace("https://github.com/", "")
                telegram.notify_user(user, f"✅ <b>Verified fixed — {repo_short}</b>\n"
                                     f"Устранено с прошлого скана: {len(reg['closed'])}. Рескан подтвердил исправление.")
            except Exception: _log.warning("[notify] verified-fixed telegram FAIL user=%s", user.id, exc_info=True)
      except Exception:
        _log.warning("[notify] regress reconcile FAIL user=%s repo=%s", user.id, repo_url, exc_info=True)
    try:
        from .models import Repo
        from . import telegram
        repo_short = repo_url.replace("https://github.com/", "").rstrip("/")
        mon = db.scalar(select(Repo).where(Repo.user_id == user.id, Repo.full_name == repo_short,
                                           Repo.monitoring.is_(True), Repo.notify_channel == "telegram"))
        if mon and user.telegram_chat_id:
            telegram.notify_user(user, f"🔍 <b>Скан {repo_short} завершён</b>\n"
                                 f"Оценка: {scan.grade or '—'} · находок: {len(scan.findings)}. "
                                 f"Детали — в кабинете red-team.tech.")
    except Exception:
        _log.warning("[notify] monitoring telegram FAIL user=%s repo=%s", user.id, repo_url, exc_info=True)


def _run_scan_job(scan_id: int, repo_url: str, tier: str, loc: int, github_token: str | None):
    """Фоновая задача: каскад → находки → списание при успехе. Своя DB-сессия (другой поток)."""
    from .db import SessionLocal
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        if scan is None:
            return
        user = db.get(User, scan.user_id)
        addons = _repo_addons(db, scan.user_id, repo_url)   # гейтинг платных фич
        try:
            result = gpu_client.run_scan(repo_url, tier, loc, github_token,
                                         pii=("pdn" in addons), secrets=("secrets" in addons))
        except gpu_client.ScanError as e:
            scan.status = "failed"; scan.error = e.user_message; scan.finished_at = utcnow()
            db.commit()
            return
        # успех → списываем (гейт баланса уже был на входе; при гонке — редкий фейл)
        try:
            ledger.apply(db, user, -scan.cost_kopecks, reason="scan", ref=str(scan.id))
        except ledger.InsufficientFunds:
            scan.status = "failed"; scan.error = "Недостаточно средств на момент завершения — пополните баланс."
            scan.finished_at = utcnow(); db.commit()
            return
        for f in result["findings"]:
            db.add(Finding(scan_id=scan.id, **{**_fit_finding(f), "paywalled": False}))
        scan.status = "done"; scan.grade = result["grade"]; scan.finished_at = utcnow()
        db.commit(); db.refresh(scan)
        _notify_after_scan(db, user, repo_url, scan, result["findings"], regress_on=("regress" in addons))
        try: ledger.check_low_balance(db, user)      # алерт (телега+почта) при падении ниже пользоват. порога
        except Exception: _log.warning("[scan job %s] low_balance check FAIL", scan_id, exc_info=True)
    except Exception:
        _log.exception("[scan job %s] UNEXPECTED repo=%s tier=%s", scan_id, repo_url, tier)
        try:
            db.rollback()
            scan = db.get(Scan, scan_id)
            if scan and scan.status == "running":
                scan.status = "failed"; scan.error = "Внутренняя ошибка скана — попробуйте позже."
                scan.finished_at = utcnow(); db.commit()
        except Exception:
            _log.exception("[scan job %s] rollback/mark-failed FAIL", scan_id)
    finally:
        db.close()


@router.post("")
def create_scan(body: ScanRequest, db: DbSession = Depends(get_db),
                user: User = Depends(current_user)):
    """Поставить скан в очередь: кеш по коммиту → гейт баланса → фон. Возвращает scan_id (poll статуса)."""
    # КЕШ: тот же репо+тир+коммит+ВЕРСИЯ ПАЙПЛАЙНА уже сканировали → мгновенно, без GPU и списания.
    # pipeline_version гейт: результаты старого пайплайна (мусор) НЕ отдаём — рескан пойдёт заново.
    sha = gpu_client.resolve_commit_sha(body.repo_url, _provider_token(user, body.repo_url))
    if sha:
        cached = db.scalar(select(Scan).where(
            Scan.user_id == user.id, Scan.repo_url == body.repo_url,
            Scan.tier == body.tier, Scan.commit_sha == sha, Scan.status == "done",
            Scan.pipeline_version == PIPELINE_VERSION
        ).order_by(Scan.id.desc()))
        if cached is not None:
            _cf, _uc, _st = _conf_split(cached.findings)
            return {"id": cached.id, "repo_url": cached.repo_url, "status": "done", "grade": cached.grade,
                    "loc": cached.loc, "tier": cached.tier, "cost_kopecks": 0, "cached": True,
                    "balance_kopecks": user.balance_kopecks,
                    "n_confirmed": len(_cf), "n_uncertain": len(_uc), "n_static": len(_st),
                    "findings": [_finding_public(f) for f in _cf + _uc + _st]}

    loc = gpu_client.estimate_loc(body.repo_url, _provider_token(user, body.repo_url))
    cost = scan_cost_kopecks(loc, body.tier)
    # Гейт баланса на входе (без списания — спишем при успехе в джобе)
    if user.balance_kopecks < cost:
        raise HTTPException(status_code=402, detail={
            "error": "insufficient_funds", "cost_kopecks": cost,
            "balance_kopecks": user.balance_kopecks, "topup_needed_kopecks": cost - user.balance_kopecks})

    scan = Scan(user_id=user.id, repo_url=body.repo_url, commit_sha=sha, pipeline_version=PIPELINE_VERSION,
                loc=loc, tier=body.tier, cost_kopecks=cost, status="running", started_at=utcnow())
    db.add(scan)
    db.commit()
    db.refresh(scan)

    _enqueue_scan(scan.id, body.repo_url, body.tier, loc, _provider_token(user, body.repo_url))

    # сразу возвращаем «running» — фронт поллит GET /scans/{id}
    return {"id": scan.id, "repo_url": scan.repo_url, "status": "running", "grade": None,
            "loc": scan.loc, "tier": scan.tier, "cost_kopecks": cost,
            "balance_kopecks": user.balance_kopecks, "findings": []}


@router.get("")
def list_scans(db: DbSession = Depends(get_db), user: User = Depends(current_user)):
    scans = db.scalars(select(Scan).where(Scan.user_id == user.id).order_by(Scan.id.desc())).all()
    return [{"id": s.id, "repo_url": s.repo_url, "status": s.status, "grade": s.grade,
             "loc": s.loc, "cost_kopecks": s.cost_kopecks,
             "findings_count": len(s.findings)} for s in scans]


@router.get("/{scan_id}")
def get_scan(scan_id: int, db: DbSession = Depends(get_db), user: User = Depends(current_user)):
    scan = db.get(Scan, scan_id)
    if scan is None or scan.user_id != user.id:
        raise HTTPException(status_code=404, detail="Скан не найден")
    _cf, _uc, _st = _conf_split(scan.findings)   # подтверждённые → подозрительные → статик-анализ
    return {"id": scan.id, "repo_url": scan.repo_url, "status": scan.status, "error": scan.error,
            "grade": scan.grade, "loc": scan.loc, "tier": scan.tier, "cost_kopecks": scan.cost_kopecks,
            "balance_kopecks": user.balance_kopecks, "verified_fixed": scan.verified_fixed,
            "n_confirmed": len(_cf), "n_uncertain": len(_uc), "n_static": len(_st),
            "findings": [_finding_public(f) for f in _cf + _uc + _st]}


_STATUS_MAP = {"fixed": "fixed", "snooze": "snoozed", "false_positive": "false_positive", "reopen": "open"}


class FindingStatus(BaseModel):
    action: str    # fixed | snooze | false_positive | reopen

    @field_validator("action")
    @classmethod
    def _a(cls, v: str) -> str:
        if v not in _STATUS_MAP:
            raise ValueError("action: fixed | snooze | false_positive | reopen")
        return v


@router.post("/{scan_id}/findings/{finding_id}/status")
def set_finding_status(scan_id: int, finding_id: int, body: FindingStatus,
                       db: DbSession = Depends(get_db), user: User = Depends(current_user)):
    """Действие на находке: Починил / Отложить / Ложное / Вернуть. Только владелец скана."""
    scan = db.get(Scan, scan_id)
    if scan is None or scan.user_id != user.id:
        raise HTTPException(status_code=404, detail="Скан не найден")
    f = db.get(Finding, finding_id)
    if f is None or f.scan_id != scan_id:
        raise HTTPException(status_code=404, detail="Находка не найдена")
    f.status = _STATUS_MAP[body.action]
    f.status_at = utcnow()
    db.commit()
    return {"ok": True, "id": f.id, "status": f.status}


def _e(s) -> str:
    return _html.escape(str(s or ""))


def _render_report(scan: Scan) -> str:
    """Самодостаточный HTML-отчёт (для скачивания)."""
    rows = ""
    for i, f in enumerate(scan.findings, 1):
        fix = ""
        if not f.paywalled:
            if f.poc:
                fix += f"<div class=cap>Как эксплуатируется</div><pre>{_e(f.poc)}</pre>"
            if f.fixCode:
                fix += f"<div class=cap>Фикс (diff)</div><pre class=add>{_e(f.fixCode)}</pre>"
            if f.fixPrompt:
                fix += f"<div class=cap>Промпт для Cursor</div><pre>«{_e(f.fixPrompt)}»</pre>"
        rows += (f"<div class=finding><div class=fh><span class='dot {(_e(f.severity))}'></span>"
                 f"<b>{i}. {_e(f.title)}</b><span class=conf>{'✓ подтверждено судьёй (статически)' if f.confidence=='confirmed' else '⚠ требует проверки'}</span></div>"
                 f"<div class=meta>{_e(f.file)}:{f.line} · severity {_e(f.severity)} · {' · '.join(_e(t) for t in (f.tags or []))}</div>"
                 f"<div class=why>{_e(f.why or f.teaser)}</div>{fix}</div>")
    dt = scan.finished_at.strftime("%d.%m.%Y %H:%M") if scan.finished_at else ""
    return f"""<!DOCTYPE html><html lang=ru><head><meta charset=UTF-8>
<title>Отчёт red-team.tech · {_e(scan.repo_url)}</title><style>
body{{font-family:-apple-system,Segoe UI,Roboto,sans-serif;background:#08090A;color:#D0D6E0;max-width:860px;margin:0 auto;padding:40px 24px;line-height:1.6}}
h1{{color:#fff;font-size:26px;margin:0 0 4px}} .sub{{color:#8A8F98;font-family:monospace;margin-bottom:24px}}
.grade{{display:inline-block;border:1px solid #F2994A;color:#F2994A;border-radius:6px;padding:2px 12px;font-weight:700;font-size:20px}}
.finding{{border:1px solid #23252A;border-radius:12px;padding:18px;margin:14px 0;background:#0F1011}}
.fh{{display:flex;align-items:center;gap:10px;color:#fff;font-size:16px}} .conf{{margin-left:auto;color:#27A644;font-size:12px;font-family:monospace}}
.dot{{width:9px;height:9px;border-radius:9px;display:inline-block}} .critical{{background:#EB5757}} .high{{background:#F2994A}} .medium{{background:#E4F222}} .low{{background:#27A644}}
.meta{{color:#8A8F98;font-family:monospace;font-size:12px;margin:8px 0}} .why{{margin:8px 0}}
.cap{{color:#8A8F98;font-size:11px;text-transform:uppercase;margin:12px 0 4px;font-family:monospace}}
pre{{background:#0B0C0D;border:1px solid #23252A;border-radius:8px;padding:12px;font-size:12.5px;white-space:pre-wrap;overflow-x:auto}} pre.add{{color:#27A644}}
.ft{{color:#62666D;font-size:12px;border-top:1px solid #23252A;margin-top:28px;padding-top:16px}}
</style></head><body>
<h1>Отчёт о сканировании</h1><div class=sub>{_e(scan.repo_url)}</div>
<div><span class=grade>{_e(scan.grade)}</span> &nbsp; {len(scan.findings)} находок · ~{round((scan.loc or 0)/1000)}K строк · {dt}</div>
<h2 style="color:#fff;font-size:18px;margin-top:28px">Находки</h2>{rows or '<p>Находок не обнаружено.</p>'}
<div class=ft>Сгенерировано red-team.tech · AI-native AppSec-сканер · Самозанятый Соколенко М.В., ИНН 772374232935</div>
</body></html>"""


_SEV_RGB = {"critical": (235, 87, 87), "high": (242, 153, 74), "medium": (228, 200, 34), "low": (39, 166, 68)}
_FONT_DIRS = ["/usr/share/fonts/truetype/dejavu", "/usr/share/fonts/dejavu",
              "/usr/share/fonts/TTF", "C:/Windows/Fonts"]


def _font(name: str) -> str | None:
    import os
    for d in _FONT_DIRS:
        p = os.path.join(d, name)
        if os.path.exists(p):
            return p
    return None


def _render_pdf(scan: Scan) -> bytes:
    """Брендированный PDF-отчёт (fpdf2 + DejaVu для кириллицы). Для команды/заказчика."""
    from fpdf import FPDF
    reg, bold, mono = _font("DejaVuSans.ttf"), _font("DejaVuSans-Bold.ttf"), _font("DejaVuSansMono.ttf")
    if not reg:
        raise HTTPException(status_code=503, detail="PDF-шрифт недоступен на сервере")
    pdf = FPDF(format="A4")
    pdf.set_auto_page_break(True, margin=16)
    pdf.add_font("DV", "", reg)
    pdf.add_font("DV", "B", bold or reg)
    pdf.add_font("DVM", "", mono or reg)
    pdf.add_page()
    W = pdf.epw
    # шапка
    pdf.set_font("DVM", "B", 15); pdf.set_text_color(239, 23, 53)
    pdf.cell(0, 9, "red-team.tech", new_x="LMARGIN", new_y="NEXT")
    pdf.set_text_color(20, 20, 20); pdf.set_font("DV", "B", 20)
    pdf.cell(0, 11, "Отчёт о сканировании", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("DVM", "", 10); pdf.set_text_color(120, 120, 120)
    dt = scan.finished_at.strftime("%d.%m.%Y %H:%M") if scan.finished_at else ""
    pdf.cell(0, 6, f"{scan.repo_url}", new_x="LMARGIN", new_y="NEXT")
    grade = scan.grade or "?"
    pdf.cell(0, 6, f"оценка {grade}  ·  находок {len(scan.findings)}  ·  ~{round((scan.loc or 0)/1000)}K строк  ·  {dt}",
             new_x="LMARGIN", new_y="NEXT")
    pdf.ln(4); pdf.set_draw_color(210, 210, 210); pdf.line(pdf.l_margin, pdf.get_y(), pdf.l_margin + W, pdf.get_y()); pdf.ln(6)

    for i, f in enumerate(scan.findings, 1):
        r, g, b = _SEV_RGB.get(f.severity, (120, 120, 120))
        pdf.set_fill_color(r, g, b); pdf.rect(pdf.l_margin, pdf.get_y() + 1.5, 3, 3, "F")
        pdf.set_x(pdf.l_margin + 6)
        pdf.set_font("DV", "B", 12.5); pdf.set_text_color(20, 20, 20)
        conf = "подтверждено судьёй (статически)" if f.confidence == "confirmed" else "требует проверки"
        st = {"fixed": " [починено]", "snoozed": " [отложено]", "false_positive": " [ложное]"}.get(f.status, "")
        pdf.multi_cell(0, 6, f"{i}. {f.title}{st}", new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("DVM", "", 9); pdf.set_text_color(120, 120, 120)
        tags = " · ".join(f.tags or [])
        pdf.multi_cell(0, 5, f"{f.file}:{f.line}  ·  severity {f.severity}  ·  {conf}" + (f"  ·  {tags}" if tags else ""),
                       new_x="LMARGIN", new_y="NEXT")
        if f.why or f.teaser:
            pdf.set_font("DV", "", 10.5); pdf.set_text_color(40, 40, 40)
            pdf.multi_cell(0, 5.5, (f.why or f.teaser), new_x="LMARGIN", new_y="NEXT")
        if not f.paywalled and f.fixCode:
            pdf.ln(1); pdf.set_font("DVM", "", 8.5); pdf.set_text_color(20, 100, 40)
            pdf.multi_cell(0, 4.5, f.fixCode[:1200], new_x="LMARGIN", new_y="NEXT")
        pdf.ln(4)

    pdf.set_font("DV", "", 8.5); pdf.set_text_color(140, 140, 140)
    pdf.ln(2)
    pdf.multi_cell(0, 4.5, "Сгенерировано red-team.tech · AI-native AppSec-сканер · "
                   "Самозанятый Соколенко М.В., ИНН 772374232935. Секреты маскируются; отчёт носит "
                   "информационно-аналитический характер.", new_x="LMARGIN", new_y="NEXT")
    return bytes(pdf.output())


def _brand_head(client_logo: str | None) -> str:
    """Шапка отчёта: наш бренд, либо co-branding «логотип клиента × red-team.tech»."""
    brand = "<span class=brand>red-team<span style=\"color:#1A1D21\">.tech</span></span>"
    if client_logo and client_logo.startswith("data:image/"):
        return f'<img class=clogo src="{client_logo}" alt=""><span class=cx>×</span>{brand}'
    return brand


def _repo_addons(db: DbSession, user_id: int, repo_url: str) -> set:
    """Набор включённых аддонов (RepoAddon.addon_id) для репо юзера — для гейтинга платных фич."""
    try:
        from .models import Repo, RepoAddon
        full = repo_url.replace("https://github.com/", "").rstrip("/")
        full = full[:-4] if full.endswith(".git") else full
        repo = db.scalar(select(Repo).where(Repo.user_id == user_id, Repo.full_name == full))
        if not repo:
            return set()
        return {a.addon_id for a in db.scalars(select(RepoAddon).where(RepoAddon.repo_id == repo.id)).all()}
    except Exception:
        _log.warning("[addons] lookup FAIL repo=%s", repo_url, exc_info=True)
        return set()


def _conf_split(findings):
    """3 бакета по уровню доказанности (общее для любого репо):
    confirmed — Экзекьютер подтвердил exploitable (green-check, основная секция);
    uncertain — судья смотрел, не подтвердил (⚠ ручная проверка);
    static    — сырой статик-анализ (CodeQL/нативный CWE), НЕ верифицирован судьёй (○ отдельная секция).
    Раньше static ошибочно попадал в confirmed → клиент видел «подтверждено» без вектора/PoC."""
    confirmed = [f for f in findings if getattr(f, "confidence", "") == "confirmed"]
    static = [f for f in findings if getattr(f, "confidence", "") == "static"]
    uncertain = [f for f in findings if getattr(f, "confidence", "") not in ("confirmed", "static")]
    return confirmed, uncertain, static


def _report_html_print(scan: Scan, client_logo: str | None = None) -> str:
    """Печатная (light) версия отчёта для WeasyPrint → PDF: богатый брендинг, кириллица.
    client_logo — data:image/... URI клиента для co-branding в шапке (опционально)."""
    confirmed, uncertain, static = _conf_split(scan.findings)
    ordered = confirmed + uncertain + static
    rows = ""
    for i, f in enumerate(ordered, 1):
        if uncertain and i == len(confirmed) + 1:   # разделитель перед подозрительными
            rows += ("<div class=sushead>Подозрительные — требуют ручной проверки</div>"
                     "<div class=susnote>Не подтверждены Экзекьютером как эксплуатируемые; вероятны ложные срабатывания. Проверьте вручную.</div>")
        if static and i == len(confirmed) + len(uncertain) + 1:   # разделитель перед статик-анализом
            rows += ("<div class=sushead>Статический анализ — не верифицировано</div>"
                     "<div class=susnote>Сырой вывод CodeQL/Semgrep без проверки Экзекьютером на эксплуатируемость. "
                     "Технические сигналы для ручного триажа, не подтверждённые уязвимости.</div>")
        vec = f"<div class=cap>Вектор атаки</div><div class=chain>{_e(f.attack_chain)}</div>" if f.attack_chain else ""
        extra = ""
        if not f.paywalled:
            if f.poc:
                extra += f"<div class=cap>Как эксплуатируется (PoC)</div><pre>{_e(f.poc)}</pre>"
            if f.fixCode:
                extra += f"<div class=cap>Фикс</div><pre class=add>{_e(f.fixCode)}</pre>"
            if f.fixPrompt:
                extra += f"<div class=cap>Промпт для Cursor/AI-IDE</div><pre>«{_e(f.fixPrompt)}»</pre>"
        conf = ("✓ подтверждено" if f.confidence == "confirmed"
                else "○ статический анализ" if f.confidence == "static"
                else "⚠ требует проверки")
        conf_cls = "conf" if f.confidence == "confirmed" else "conf un"   # green-check только для confirmed
        rows += (f"<div class=finding><div class=fh><span class='dot {_e(f.severity)}'></span>"
                 f"<b>{i}. {_e(f.title)}</b><span class='{conf_cls}'>{conf}</span></div>"
                 f"<div class=meta>{_e(f.file)}:{f.line} · severity {_e(f.severity)} · {' · '.join(_e(t) for t in (f.tags or []))}</div>"
                 f"<div class=why>{_e(f.why or f.teaser)}</div>{vec}{extra}</div>")
    dt = scan.finished_at.strftime("%d.%m.%Y %H:%M") if scan.finished_at else ""
    return f"""<!DOCTYPE html><html lang=ru><head><meta charset=UTF-8><style>
@page {{ size: A4; margin: 18mm 16mm; @bottom-center {{ content: "red-team.tech · стр. " counter(page) "/" counter(pages); font-size: 8pt; color: #9AA0A6; }} }}
body{{font-family:'DejaVu Sans',sans-serif;color:#1A1D21;font-size:11pt;line-height:1.5}}
.brandbar{{border-bottom:3px solid #EF1735;padding-bottom:8px;margin-bottom:16px}}
.brand{{color:#EF1735;font-weight:700;font-size:15pt;font-family:'DejaVu Sans Mono',monospace}}
h1{{font-size:20pt;margin:14px 0 2px}} .sub{{color:#6B7075;font-family:'DejaVu Sans Mono',monospace;font-size:10pt;margin-bottom:6px}}
.grade{{display:inline-block;border:1.5px solid #F2994A;color:#C77620;border-radius:6px;padding:1px 12px;font-weight:700;font-size:15pt}}
.finding{{border:1px solid #E3E6EA;border-radius:10px;padding:14px;margin:12px 0;background:#FBFCFD}}
.fh{{font-size:12.5pt}} .conf{{float:right;color:#1E8A3C;font-size:9pt;font-family:'DejaVu Sans Mono',monospace}}
.conf.un{{color:#9AA0A6}}
.dot{{width:9px;height:9px;border-radius:9px;display:inline-block;margin-right:6px}}
.critical{{background:#EB5757}}.high{{background:#F2994A}}.medium{{background:#D4B106}}.low{{background:#27A644}}
.meta{{color:#6B7075;font-family:'DejaVu Sans Mono',monospace;font-size:9pt;margin:6px 0}} .why{{margin:6px 0}}
.chain{{font-family:'DejaVu Sans Mono',monospace;font-size:9.5pt;color:#B23A1E;background:#FCF3F0;border-left:3px solid #EF1735;padding:6px 10px;border-radius:4px}}
.cap{{color:#6B7075;font-size:8.5pt;text-transform:uppercase;margin:10px 0 3px;font-family:'DejaVu Sans Mono',monospace}}
.sushead{{margin:22px 0 2px;font-size:13pt;font-weight:700;color:#6B7075;border-top:2px solid #E3E6EA;padding-top:14px}}
.susnote{{color:#9AA0A6;font-size:9pt;margin-bottom:6px}}
pre{{background:#F4F6F8;border:1px solid #E3E6EA;border-radius:6px;padding:10px;font-size:9pt;white-space:pre-wrap;font-family:'DejaVu Sans Mono',monospace}} pre.add{{color:#1E7A34}}
.ft{{color:#9AA0A6;font-size:8.5pt;border-top:1px solid #E3E6EA;margin-top:22px;padding-top:12px}}
.brandbar{{display:flex;align-items:center;gap:12px}}
.clogo{{max-height:34px;max-width:180px;vertical-align:middle}}
.cx{{color:#C2C7CC;font-size:13pt;font-weight:400}}
</style></head><body>
<div class=brandbar>{_brand_head(client_logo)}</div>
<h1>Отчёт о сканировании</h1><div class=sub>{_e(scan.repo_url)}</div>
<div><span class=grade>{_e(scan.grade or '?')}</span> &nbsp; {len(confirmed)} подтверждённых{f' · {len(uncertain)} подозрительных' if uncertain else ''} · ~{round((scan.loc or 0)/1000)}K строк · {dt}</div>
<h2 style="font-size:14pt;margin-top:22px">Находки</h2>{rows or '<p>Находок не обнаружено.</p>'}
<div class=ft>Сгенерировано red-team.tech — AI-native AppSec-сканер · Самозанятый Соколенко М.В., ИНН 772374232935.
Секреты маскируются; отчёт носит информационно-аналитический характер.</div>
</body></html>"""


def _render_pdf_best(scan: Scan, client_logo: str | None = None) -> bytes:
    """WeasyPrint (богатый брендинг, BSD) → фолбэк fpdf2, если нативные библиотеки недоступны."""
    try:
        from weasyprint import HTML
        return HTML(string=_report_html_print(scan, client_logo)).write_pdf()
    except Exception as e:
        print(f"[weasyprint unavailable, fallback fpdf2] {e}")
        return _render_pdf(scan)


@router.get("/{scan_id}/report")
def scan_report(scan_id: int, format: str = "html",
                db: DbSession = Depends(get_db), user: User = Depends(current_user)):
    scan = db.get(Scan, scan_id)
    if scan is None or scan.user_id != user.id:
        raise HTTPException(status_code=404, detail="Скан не найден")
    if format == "pdf":
        # co-branding (лого клиента) — только если на репо скана включён аддон `brand`;
        # иначе дефолтный брендинг red-team.tech (закрывает бесплатное кобрендирование).
        logo = user.report_logo if "brand" in _repo_addons(db, user.id, scan.repo_url) else None
        return Response(_render_pdf_best(scan, logo), media_type="application/pdf",
                        headers={"Content-Disposition": f'attachment; filename="red-team-report-{scan_id}.pdf"'})
    return Response(_render_report(scan), media_type="text/html; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="red-team-report-{scan_id}.html"'})
