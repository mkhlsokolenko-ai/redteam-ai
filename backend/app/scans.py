"""Сканы: pre-scan оценка объёма → гейт баланса → запуск каскада → находки (design S1→S2→S3).

Фаза 0: каскад = мок (gpu_client). Очередь Redis/worker — Фаза 1; сейчас синхронно.
"""
import math

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from . import gpu_client, ledger
from .auth import current_user
from .config import settings
from .db import get_db
from .models import Finding, Scan, User, utcnow

router = APIRouter(prefix="/scans", tags=["scans"])


def scan_cost_kopecks(loc: int) -> int:
    """Тариф тщательного скана: 1₽ за 100 строк, минимум 150₽ (модель из дизайна b2c/Pricing)."""
    by_volume = math.ceil(loc / 100) * settings.price_kopecks_per_100loc
    return max(settings.min_scan_kopecks, by_volume)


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


def _demo_finding(f: dict, free: bool = False) -> dict:
    """Находка демо-скана. free=True (первая) → показываем и фикс (why/poc/diff/промпт); иначе фикс под пейволом."""
    d = {k: f[k] for k in ("cls", "group", "severity", "confidence", "title", "tags", "teaser", "file", "line")}
    if free:
        d |= {k: f[k] for k in ("why", "poc", "fixCode", "fixPrompt")}
        d["paywalled"] = False
    else:
        d["paywalled"] = True
    return d


@router.post("/demo")
def demo_scan(body: ScanRequest):
    """Анонимный бесплатный демо-скан (design-воронка S1→S2→S3→S4): без auth, без списания.
    Первый фикс бесплатно, остальные под пейволом. Не персистится. Реальный каскад — мок в Фазе 0."""
    loc = gpu_client.estimate_loc(body.repo_url)
    result = gpu_client.run_scan(body.repo_url, body.tier, loc)
    findings = [_demo_finding(f, free=(i == 0)) for i, f in enumerate(result["findings"])]
    sev_count = {s: sum(1 for f in findings if f["severity"] == s) for s in ("critical", "high", "medium", "low")}
    conf_count = {c: sum(1 for f in findings if f["confidence"] == c) for c in ("confirmed", "uncertain")}
    return {
        "repo_url": body.repo_url, "loc": loc, "grade": result["grade"],
        "findings": findings, "summary": {"severity": sev_count, "confidence": conf_count, "total": len(findings)},
    }


@router.post("/estimate")
def estimate(body: ScanRequest, user: User = Depends(current_user)):
    """Pre-scan квота (design S1): объём → стоимость → хватает ли баланса."""
    loc = gpu_client.estimate_loc(body.repo_url)
    cost = scan_cost_kopecks(loc)
    return {
        "repo_url": body.repo_url, "loc": loc, "tier": body.tier,
        "cost_kopecks": cost, "balance_kopecks": user.balance_kopecks,
        "enough": user.balance_kopecks >= cost,
        "topup_needed_kopecks": max(0, cost - user.balance_kopecks),
    }


def _finding_public(f: Finding) -> dict:
    """Находка для списка: фикс-детали (attack_chain/sink) скрыты за пейволом (S4)."""
    d = {"id": f.id, "cls": f.cls, "group": f.group, "severity": f.severity,
         "confidence": f.confidence, "title": f.title, "tags": f.tags, "teaser": f.teaser,
         "file": f.file, "line": f.line, "paywalled": f.paywalled}
    if not f.paywalled:
        d |= {"attack_chain": f.attack_chain, "sink": f.sink, "taint_path": f.taint_path,
              "why": f.why, "poc": f.poc, "fixCode": f.fixCode, "fixPrompt": f.fixPrompt}
    return d


@router.post("")
def create_scan(body: ScanRequest, db: DbSession = Depends(get_db),
                user: User = Depends(current_user)):
    """Запустить скан: оценка → гейт баланса → списание → каскад → находки."""
    loc = gpu_client.estimate_loc(body.repo_url)
    cost = scan_cost_kopecks(loc)

    scan = Scan(user_id=user.id, repo_url=body.repo_url, loc=loc, tier=body.tier,
                cost_kopecks=cost, status="running", started_at=utcnow())
    db.add(scan)
    db.flush()

    try:
        ledger.apply(db, user, -cost, reason="scan", ref=str(scan.id))
    except ledger.InsufficientFunds as e:
        db.rollback()
        raise HTTPException(status_code=402, detail={
            "error": "insufficient_funds", "cost_kopecks": cost,
            "balance_kopecks": e.have, "topup_needed_kopecks": e.need - e.have})

    # Фаза 0: синхронный мок. Фаза 1: задача в Redis → воркер → статусы для S2.
    result = gpu_client.run_scan(body.repo_url, body.tier, loc)
    for f in result["findings"]:
        db.add(Finding(scan_id=scan.id, **f))
    scan.status = "done"
    scan.grade = result["grade"]
    scan.finished_at = utcnow()
    db.commit()
    db.refresh(scan)

    return {"id": scan.id, "status": scan.status, "grade": scan.grade,
            "loc": scan.loc, "cost_kopecks": scan.cost_kopecks,
            "balance_kopecks": user.balance_kopecks,
            "findings": [_finding_public(f) for f in scan.findings]}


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
    return {"id": scan.id, "repo_url": scan.repo_url, "status": scan.status,
            "grade": scan.grade, "loc": scan.loc, "cost_kopecks": scan.cost_kopecks,
            "findings": [_finding_public(f) for f in scan.findings]}
