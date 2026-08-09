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

from .auth import current_user
from .db import get_db
from .models import Domain, User, utcnow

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


@router.get("")
def list_domains(db: DbSession = Depends(get_db), user: User = Depends(current_user)):
    ds = db.scalars(select(Domain).where(Domain.user_id == user.id).order_by(Domain.id.desc())).all()
    return [{"id": d.id, "domain": d.domain, "method": d.method, "status": d.status,
             "authorized": d.authorized, "rdap_registrant": d.rdap_registrant} for d in ds]
