"""Админ-дашборд: продуктовые метрики, управление юзерами/затратами, публикация новостей.

Все /admin/* — под require_admin (email в settings.admin_emails). Публичный GET /news — для лендинга.
"""
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from .auth import require_admin
from .config import settings
from .db import get_db
from .models import BillingLedger, Finding, News, Scan, User, utcnow

router = APIRouter(prefix="/admin", tags=["admin"], dependencies=[Depends(require_admin)])
public = APIRouter(tags=["news"])


@router.get("/metrics")
def metrics(db: DbSession = Depends(get_db)):
    """Продуктовые + затратные метрики."""
    users = db.scalar(select(func.count(User.id))) or 0
    with_gh = db.scalar(select(func.count(User.id)).where(User.github_login.is_not(None))) or 0
    scans = db.scalar(select(func.count(Scan.id))) or 0
    scans_done = db.scalar(select(func.count(Scan.id)).where(Scan.status == "done")) or 0
    lines = int(db.scalar(select(func.coalesce(func.sum(Scan.loc), 0))) or 0)
    findings = db.scalar(select(func.count(Finding.id))) or 0
    balance_total = int(db.scalar(select(func.coalesce(func.sum(User.balance_kopecks), 0))) or 0)
    revenue = int(db.scalar(select(func.coalesce(func.sum(BillingLedger.delta_kopecks), 0))
                            .where(BillingLedger.reason == "topup", BillingLedger.delta_kopecks > 0)) or 0)
    spent = int(db.scalar(select(func.coalesce(func.sum(-BillingLedger.delta_kopecks), 0))
                          .where(BillingLedger.delta_kopecks < 0)) or 0)
    # воронка: зарегистрировались → сканировали → платили
    scanned_users = db.scalar(select(func.count(func.distinct(Scan.user_id)))) or 0
    paid_users = db.scalar(select(func.count(func.distinct(BillingLedger.user_id)))
                           .where(BillingLedger.reason == "topup")) or 0
    return {
        "users": {"total": users, "with_github": with_gh, "scanned": scanned_users, "paid": paid_users},
        "funnel": {"registered": users, "scanned": scanned_users, "paid": paid_users,
                   "conv_scan_pct": round(scanned_users / users * 100, 1) if users else 0,
                   "conv_pay_pct": round(paid_users / users * 100, 1) if users else 0},
        "scans": {"total": scans, "done": scans_done, "lines_analyzed": lines, "findings": findings},
        "money": {"revenue_kopecks": revenue, "spent_kopecks": spent, "balance_total_kopecks": balance_total,
                  "infra_month_kopecks": settings.infra_cost_month_kopecks,
                  "gross_kopecks": revenue - settings.infra_cost_month_kopecks},
    }


@router.get("/users")
def list_users(db: DbSession = Depends(get_db)):
    """Список юзеров с балансом/активностью."""
    rows = db.scalars(select(User).order_by(User.id.desc()).limit(200)).all()
    scan_counts = dict(db.execute(select(Scan.user_id, func.count(Scan.id)).group_by(Scan.user_id)).all())
    return [{"id": u.id, "email": u.email, "balance_kopecks": u.balance_kopecks,
             "github_login": u.github_login, "role": u.role, "scans": scan_counts.get(u.id, 0),
             "created_at": u.created_at.isoformat() if u.created_at else None,
             "is_admin": settings.is_admin(u.email) or u.role == "admin"} for u in rows]


# ── Новости ──────────────────────────────────────────────────────────────────
class NewsIn(BaseModel):
    title: str = Field(min_length=2, max_length=200)
    body: str = Field(min_length=1)
    tag: str | None = None
    published: bool = True


def _news_dict(n: News) -> dict:
    return {"id": n.id, "title": n.title, "body": n.body, "tag": n.tag,
            "published": n.published, "created_at": n.created_at.isoformat() if n.created_at else None}


@router.get("/news")
def admin_news(db: DbSession = Depends(get_db)):
    """Все новости (вкл. черновики) — для админ-редактора."""
    rows = db.scalars(select(News).order_by(News.id.desc()).limit(100)).all()
    return [_news_dict(n) for n in rows]


@router.post("/news")
def create_news(body: NewsIn, db: DbSession = Depends(get_db)):
    n = News(title=body.title.strip(), body=body.body.strip(), tag=(body.tag or "").strip() or None,
             published=body.published)
    db.add(n); db.commit(); db.refresh(n)
    return _news_dict(n)


@router.patch("/news/{news_id}")
def update_news(news_id: int, body: NewsIn, db: DbSession = Depends(get_db)):
    n = db.get(News, news_id)
    if n is None:
        raise HTTPException(status_code=404, detail="Новость не найдена")
    n.title, n.body = body.title.strip(), body.body.strip()
    n.tag = (body.tag or "").strip() or None
    n.published = body.published
    db.commit(); db.refresh(n)
    return _news_dict(n)


@router.delete("/news/{news_id}")
def delete_news(news_id: int, db: DbSession = Depends(get_db)):
    n = db.get(News, news_id)
    if n is not None:
        db.delete(n); db.commit()
    return {"ok": True}


@public.get("/news")
def public_news(db: DbSession = Depends(get_db)):
    """Опубликованные новости для лендинга (без auth)."""
    rows = db.scalars(select(News).where(News.published.is_(True)).order_by(News.id.desc()).limit(12)).all()
    return {"items": [_news_dict(n) for n in rows]}
