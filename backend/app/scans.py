"""Сканы: pre-scan оценка объёма → гейт баланса → запуск каскада → находки (design S1→S2→S3).

Фаза 0: каскад = мок (gpu_client). Очередь Redis/worker — Фаза 1; сейчас синхронно.
"""
import html as _html
import math

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from . import gpu_client, ledger
from .auth import current_user
from .config import settings
from .db import get_db
from .models import Finding, Scan, User, utcnow

router = APIRouter(prefix="/scans", tags=["scans"])


def scan_cost_kopecks(loc: int, tier: str = "thorough") -> int:
    """Тариф по объёму и тиру.
    Быстрый: 1₽/100 строк, мин 50₽. Тщательный: 3₽/100 до 100K, 1.5₽/100 выше (объёмный дисконт), мин 150₽."""
    if tier == "fast":
        cost = math.ceil(loc / 100) * settings.price_kopecks_per_100loc_fast
        return max(settings.min_fast_kopecks, cost)
    thr = settings.thorough_discount_threshold_loc
    if loc <= thr:
        cost = math.ceil(loc / 100) * settings.price_kopecks_per_100loc_thorough
    else:
        cost = ((thr // 100) * settings.price_kopecks_per_100loc_thorough
                + math.ceil((loc - thr) / 100) * settings.price_kopecks_per_100loc_thorough_hi)
    return max(settings.min_scan_kopecks, cost)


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
def demo_scan(body: ScanRequest):
    """Анонимный бесплатный демо-скан (design-воронка S1→S2→S3→S4): без auth, без списания.
    Первый фикс бесплатно, остальные под пейволом. Не персистится. Реальный каскад — мок в Фазе 0."""
    loc = gpu_client.estimate_loc(body.repo_url)
    result = gpu_client.run_scan(body.repo_url, body.tier, loc)
    findings = [_demo_finding(f, free=(i == 0)) for i, f in enumerate(result["findings"])]
    sev_count = {s: sum(1 for f in findings if f["severity"] == s) for s in ("critical", "high", "medium", "low")}
    conf_count = {c: sum(1 for f in findings if f["confidence"] == c) for c in ("confirmed", "uncertain")}
    return {
        "repo_url": body.repo_url, "loc": loc, "tier": body.tier, "grade": result["grade"],
        "findings": findings, "summary": {"severity": sev_count, "confidence": conf_count, "total": len(findings)},
    }


@router.post("/estimate-public")
def estimate_public(body: ScanRequest):
    """Публичная оценка объёма и цены (без auth) — для экрана выбора глубины на лендинге."""
    loc = gpu_client.estimate_loc(body.repo_url)
    return {"repo_url": body.repo_url, "loc": loc,
            "cost_fast_kopecks": scan_cost_kopecks(loc, "fast"),
            "cost_thorough_kopecks": scan_cost_kopecks(loc, "thorough")}


@router.post("/estimate")
def estimate(body: ScanRequest, user: User = Depends(current_user)):
    """Pre-scan квота (design S1): объём → стоимость → хватает ли баланса."""
    loc = gpu_client.estimate_loc(body.repo_url)
    cost = scan_cost_kopecks(loc, body.tier)
    return {
        "repo_url": body.repo_url, "loc": loc, "tier": body.tier,
        "cost_kopecks": cost, "balance_kopecks": user.balance_kopecks,
        "enough": user.balance_kopecks >= cost,
        "topup_needed_kopecks": max(0, cost - user.balance_kopecks),
    }


def _finding_public(f: Finding) -> dict:
    """Находка для списка. Цепочка-улика (attack_chain/sink/taint_path/why) — всегда (наживка);
    фикс (poc/diff/промпт) — только когда находка открыта (не за пейволом)."""
    d = {"id": f.id, "cls": f.cls, "group": f.group, "severity": f.severity,
         "confidence": f.confidence, "title": f.title, "tags": f.tags, "teaser": f.teaser,
         "file": f.file, "line": f.line, "paywalled": f.paywalled,
         "attack_chain": f.attack_chain, "sink": f.sink, "taint_path": f.taint_path, "why": f.why}
    if not f.paywalled:
        d |= {"poc": f.poc, "fixCode": f.fixCode, "fixPrompt": f.fixPrompt}
    return d


@router.post("")
def create_scan(body: ScanRequest, db: DbSession = Depends(get_db),
                user: User = Depends(current_user)):
    """Запустить скан: оценка → гейт баланса → списание → каскад → находки."""
    loc = gpu_client.estimate_loc(body.repo_url)
    cost = scan_cost_kopecks(loc, body.tier)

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

    result = gpu_client.run_scan(body.repo_url, body.tier, loc)
    for f in result["findings"]:
        # владелец оплатил тщательный скан → фиксы открыты
        db.add(Finding(scan_id=scan.id, **{**f, "paywalled": False}))
    scan.status = "done"
    scan.grade = result["grade"]
    scan.finished_at = utcnow()
    db.commit()
    db.refresh(scan)

    # предупреждение о низком балансе (< минимума на скан)
    if user.balance_kopecks < settings.min_scan_kopecks:
        from . import emails
        try: emails.send_low_balance(user.email, user.balance_kopecks)
        except Exception: pass

    return {"id": scan.id, "status": scan.status, "grade": scan.grade,
            "loc": scan.loc, "tier": scan.tier, "cost_kopecks": scan.cost_kopecks,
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
            "grade": scan.grade, "loc": scan.loc, "tier": scan.tier, "cost_kopecks": scan.cost_kopecks,
            "findings": [_finding_public(f) for f in scan.findings]}


def _e(s) -> str:
    return _html.escape(str(s or ""))


def _render_report(scan: Scan) -> str:
    """Самодостаточный HTML-отчёт (для скачивания)."""
    rows = ""
    for i, f in enumerate(scan.findings, 1):
        fix = ""
        if not f.paywalled:
            fix = (f"<div class=cap>Как эксплуатируется</div><pre>{_e(f.poc)}</pre>"
                   f"<div class=cap>Фикс (diff)</div><pre class=add>{_e(f.fixCode)}</pre>"
                   f"<div class=cap>Промпт для Cursor</div><pre>«{_e(f.fixPrompt)}»</pre>")
        rows += (f"<div class=finding><div class=fh><span class='dot {(_e(f.severity))}'></span>"
                 f"<b>{i}. {_e(f.title)}</b><span class=conf>{'✓ подтверждено' if f.confidence=='confirmed' else '⚠ требует проверки'}</span></div>"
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


@router.get("/{scan_id}/report")
def scan_report(scan_id: int, db: DbSession = Depends(get_db), user: User = Depends(current_user)):
    scan = db.get(Scan, scan_id)
    if scan is None or scan.user_id != user.id:
        raise HTTPException(status_code=404, detail="Скан не найден")
    return Response(_render_report(scan), media_type="text/html; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="red-team-report-{scan_id}.html"'})
