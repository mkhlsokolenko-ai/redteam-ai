"""Подтверждение владения доменом для black-box (docs/DOMAIN-AUTH-FLOW.md).

Слои: (B) контроль над доменом — DNS-TXT `red-team-verify=<token>` или файл
`/.well-known/red-team-verify.txt`; (C) явное RoE-согласие; (D) RDAP-бонус.
Телефон-OTP (слой A) — отдельно (SMS.RU, позже).
"""
import re
import secrets

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

import logging as _logging

from .auth import current_user
from .db import get_db
from .models import BlackboxFinding, BlackboxScan, Domain, DomainAddon, User, utcnow

_log = _logging.getLogger("redteam.argus")

router = APIRouter(prefix="/domains", tags=["domains"])

ROE_VERSION = "1.0"
ROE_TEXT = ("Я владею этим доменом или официально уполномочен проводить его тестирование на "
            "безопасность. Принимаю условия и понимаю, что будет выполнен активный (black-box) тест.")
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](-?[a-z0-9])*\.)+[a-z]{2,}$")


def _norm(d: str) -> str:
    d = d.strip().lower().rstrip(".")
    d = re.sub(r"^https?://", "", d).split("/")[0]
    if not _DOMAIN_RE.match(d):
        raise HTTPException(status_code=422, detail="Некорректное доменное имя")
    return d


class AddDomain(BaseModel):
    domain: str
    method: str = "dns-txt"


@router.post("")
def add_domain(body: AddDomain, db: DbSession = Depends(get_db), user: User = Depends(current_user)):
    if body.method not in ("dns-txt", "file"):
        raise HTTPException(status_code=422, detail="method: dns-txt | file")
    domain = _norm(body.domain)
    d = db.scalar(select(Domain).where(Domain.user_id == user.id, Domain.domain == domain))
    if d is None:
        d = Domain(user_id=user.id, domain=domain, method=body.method, token=secrets.token_hex(16))
        db.add(d)
    else:
        d.method = body.method
    db.commit(); db.refresh(d)
    return _instructions(d)


def _instructions(d: Domain) -> dict:
    return {
        "id": d.id, "domain": d.domain, "method": d.method, "status": d.status,
        "authorized": d.authorized,
        "dns_txt": {"host": d.domain, "type": "TXT", "value": f"red-team-verify={d.token}"},
        "file": {"url": f"https://{d.domain}/.well-known/red-team-verify.txt", "content": d.token},
        "roe_consent_at": d.roe_consent_at.isoformat() if d.roe_consent_at else None,
    }


def _check_dns_txt(domain: str, token: str) -> bool:
    try:
        import dns.resolver
        for rr in dns.resolver.resolve(domain, "TXT", lifetime=8):
            if f"red-team-verify={token}" in rr.to_text().strip('"'):
                return True
    except Exception:
        return False
    return False


def _check_file(domain: str, token: str) -> bool:
    try:
        r = httpx.get(f"https://{domain}/.well-known/red-team-verify.txt", timeout=8, follow_redirects=True)
        return r.status_code == 200 and token in r.text
    except Exception:
        return False


def _rdap_registrant(domain: str) -> str | None:
    try:
        r = httpx.get(f"https://rdap.org/domain/{domain}", timeout=8, follow_redirects=True)
        if r.status_code != 200:
            return None
        for e in r.json().get("entities", []):
            if "registrant" in e.get("roles", []):
                for item in e.get("vcardArray", [[], []])[1]:
                    if item[0] == "fn":
                        return str(item[3])[:256]
    except Exception:
        return None
    return None


@router.post("/{domain_id}/verify")
def verify_domain(domain_id: int, db: DbSession = Depends(get_db), user: User = Depends(current_user)):
    d = db.get(Domain, domain_id)
    if d is None or d.user_id != user.id:
        raise HTTPException(status_code=404, detail="Домен не найден")
    ok = _check_dns_txt(d.domain, d.token) if d.method == "dns-txt" else _check_file(d.domain, d.token)
    d.status = "verified" if ok else "failed"
    if ok:
        d.verified_at = utcnow(); d.last_reverify_at = utcnow()
        d.rdap_registrant = _rdap_registrant(d.domain)
    db.commit(); db.refresh(d)
    return {"ok": ok, "status": d.status, "rdap_registrant": d.rdap_registrant,
            "authorized": d.authorized, **({} if ok else {"hint": "Запись не найдена — проверь публикацию и подожди DNS-пропагацию"})}


class Consent(BaseModel):
    agree: bool


@router.post("/{domain_id}/consent")
def consent(domain_id: int, body: Consent, request: Request,
            db: DbSession = Depends(get_db), user: User = Depends(current_user)):
    d = db.get(Domain, domain_id)
    if d is None or d.user_id != user.id:
        raise HTTPException(status_code=404, detail="Домен не найден")
    if not body.agree:
        raise HTTPException(status_code=400, detail="Требуется согласие RoE")
    if d.status != "verified":
        raise HTTPException(status_code=400, detail="Сначала подтвердите владение доменом")
    d.roe_consent_at = utcnow()
    d.roe_ip = request.client.host if request.client else None
    d.roe_version = ROE_VERSION
    db.commit()
    return {"ok": True, "authorized": d.authorized, "roe_text": ROE_TEXT, "roe_version": ROE_VERSION}


# 👁 Аргус — каталог подключаемых на домен фич (тиры мониторинга), помесячно
ARGUS_ADDONS = {
    "argus_basic": {"name": "👁 Аргус · Базовый", "price": 149000, "period": "mo", "icon": "👁",
                    "desc": "Еженедельный ре-скан внешних экспозиций и мисконфигов + алерт на новое."},
    "argus_ai":    {"name": "👁 Аргус · AI-native", "price": 390000, "period": "mo", "icon": "🧠",
                    "desc": "Всё из базового + аудит share-роутов на индексацию UGC + классификация чувствительности нашей моделью (OWASP LLM08)."},
    "argus_deep":  {"name": "👁 Аргус · Глубокий", "price": 200000, "period": "mo", "icon": "🌐",
                    "desc": "+ Amass (ASN/netblock, забытые dev/staging-сабдомены) + ежедневный ре-скан."},
}


def _domain_addons(db: DbSession, domain_id: int) -> list:
    return [a.addon_id for a in db.scalars(select(DomainAddon).where(
        DomainAddon.domain_id == domain_id, DomainAddon.active.is_(True))).all()]


@router.get("/addons")
def argus_addon_catalog():
    return [{"id": k, **v} for k, v in ARGUS_ADDONS.items()]


@router.get("")
def list_domains(db: DbSession = Depends(get_db), user: User = Depends(current_user)):
    ds = db.scalars(select(Domain).where(Domain.user_id == user.id).order_by(Domain.id.desc())).all()
    out = []
    for d in ds:
        addons = _domain_addons(db, d.id)
        sc = db.scalar(select(BlackboxScan).where(BlackboxScan.domain_id == d.id).order_by(BlackboxScan.id.desc()))
        out.append({"id": d.id, "domain": d.domain, "method": d.method, "status": d.status,
                    "authorized": d.authorized, "rdap_registrant": d.rdap_registrant,
                    "addons": addons, "monitoring": bool(addons),
                    "last_scan": ({"status": sc.status, "n_findings": sc.n_findings, "n_hosts": sc.n_hosts,
                                   "created_at": sc.created_at.isoformat() if sc.created_at else None} if sc else None)})
    return out


class AddonToggle(BaseModel):
    enable: bool


@router.post("/{domain_id}/addons/{addon_id}")
def toggle_argus_addon(domain_id: int, addon_id: str, body: AddonToggle,
                       db: DbSession = Depends(get_db), user: User = Depends(current_user)):
    from . import ledger
    from datetime import timedelta
    if addon_id not in ARGUS_ADDONS:
        raise HTTPException(status_code=404, detail="Неизвестная функция")
    d = db.get(Domain, domain_id)
    if not d or d.user_id != user.id:
        raise HTTPException(status_code=404, detail="Домен не найден")
    meta = ARGUS_ADDONS[addon_id]
    ra = db.scalar(select(DomainAddon).where(DomainAddon.domain_id == domain_id, DomainAddon.addon_id == addon_id))
    if body.enable:
        if ra and ra.active:
            return {"ok": True, "already": True}
        try:
            ledger.apply(db, user, -meta["price"], reason="argus", ref=f"{domain_id}:{addon_id}")
        except ledger.InsufficientFunds as e:
            db.rollback()
            raise HTTPException(status_code=402, detail={"error": "insufficient_funds",
                               "cost_kopecks": meta["price"], "topup_needed_kopecks": e.need - e.have})
        if ra is None:
            ra = DomainAddon(domain_id=domain_id, user_id=user.id, addon_id=addon_id); db.add(ra)
        ra.active = True; ra.enabled_at = utcnow(); ra.next_charge_at = utcnow() + timedelta(days=30)
        db.commit()
        return {"ok": True, "charged_kopecks": meta["price"], "balance_kopecks": user.balance_kopecks}
    else:
        if ra:
            ra.active = False; db.commit()
        return {"ok": True, "disabled": True}


# ── 👁 Аргус / EASM — скан внешней поверхности авторизованного домена ─────────────
def _run_blackbox_job(scan_id: int):
    """Исполняется arq-воркером: GPU-воркер (subfinder→httpx→nuclei) → сохранить находки. RoE уже проверен."""
    from . import gpu_client
    from .db import SessionLocal
    db = SessionLocal()
    try:
        sc = db.get(BlackboxScan, scan_id)
        if not sc:
            return
        sc.status = "running"
        db.commit()
        try:
            res = gpu_client.run_easm(sc.domain, deep=sc.deep)
        except Exception as e:
            sc.status = "failed"; sc.error = str(e)[:500]; sc.finished_at = utcnow(); db.commit()
            _log.warning("[argus] scan %s FAIL: %s", scan_id, e)
            return
        for f in (res.get("findings") or []):
            db.add(BlackboxFinding(scan_id=scan_id, kind=(f.get("kind") or "")[:96],
                                   severity=(f.get("severity") or "low")[:8], title=(f.get("title") or "")[:256],
                                   url=(f.get("url") or "")[:512], evidence=(f.get("evidence") or "")[:2000],
                                   tags=f.get("tags") or []))
        sc.n_hosts = res.get("n_hosts", 0)
        sc.n_findings = len(res.get("findings") or [])
        sc.status = "done"; sc.finished_at = utcnow()
        db.commit()
        _log.info("[argus] scan %s готово: hosts=%s findings=%s", scan_id, sc.n_hosts, sc.n_findings)
    finally:
        db.close()


def _enqueue_blackbox(scan_id: int):
    """arq-очередь (durable), фолбэк — фоновый поток."""
    try:
        import asyncio
        from arq import create_pool
        from arq.connections import RedisSettings
        from .config import settings as _s
        async def _q():
            pool = await create_pool(RedisSettings.from_dsn(_s.redis_url or "redis://redis:6379/0"))
            await pool.enqueue_job("run_blackbox_task", scan_id)
            await pool.close()
        asyncio.run(_q())
    except Exception:
        _log.warning("[argus] arq недоступен, фолбэк-поток", exc_info=True)
        import threading
        threading.Thread(target=_run_blackbox_job, args=(scan_id,), daemon=True).start()


class EasmStart(BaseModel):
    deep: bool = False


@router.post("/{domain_id}/blackbox")
def start_blackbox(domain_id: int, body: EasmStart, db: DbSession = Depends(get_db), user: User = Depends(current_user)):
    d = db.get(Domain, domain_id)
    if not d or d.user_id != user.id:
        raise HTTPException(status_code=404, detail="Домен не найден")
    if not d.authorized:
        raise HTTPException(status_code=403, detail="Домен не авторизован — подтвердите владение и RoE-согласие")
    running = db.scalar(select(BlackboxScan).where(BlackboxScan.domain_id == domain_id,
                                                   BlackboxScan.status.in_(("queued", "running"))))
    if running:
        return {"scan_id": running.id, "status": running.status, "already": True}
    deep = bool(body.deep) or ("argus_deep" in _domain_addons(db, domain_id))
    sc = BlackboxScan(user_id=user.id, domain_id=domain_id, domain=d.domain, deep=deep, status="queued")
    db.add(sc); db.commit()
    _enqueue_blackbox(sc.id)
    return {"scan_id": sc.id, "status": "queued"}


@router.get("/{domain_id}/blackbox")
def blackbox_results(domain_id: int, db: DbSession = Depends(get_db), user: User = Depends(current_user)):
    d = db.get(Domain, domain_id)
    if not d or d.user_id != user.id:
        raise HTTPException(status_code=404, detail="Домен не найден")
    sc = db.scalar(select(BlackboxScan).where(BlackboxScan.domain_id == domain_id).order_by(BlackboxScan.id.desc()))
    if not sc:
        return {"scan": None, "findings": []}
    fs = db.scalars(select(BlackboxFinding).where(BlackboxFinding.scan_id == sc.id)).all()
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    fs = sorted(fs, key=lambda f: order.get(f.severity, 4))
    return {"scan": {"id": sc.id, "status": sc.status, "domain": sc.domain, "deep": sc.deep,
                     "n_hosts": sc.n_hosts, "n_findings": sc.n_findings, "error": sc.error,
                     "created_at": sc.created_at.isoformat() if sc.created_at else None,
                     "finished_at": sc.finished_at.isoformat() if sc.finished_at else None},
            "findings": [{"kind": f.kind, "severity": f.severity, "title": f.title, "url": f.url,
                          "evidence": f.evidence, "tags": f.tags} for f in fs]}
