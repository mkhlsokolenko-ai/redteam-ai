"""Админ-дашборд: продуктовые метрики, управление юзерами/затратами, публикация новостей.

Все /admin/* — под require_admin (email в settings.admin_emails). Публичный GET /news — для лендинга.
"""
import hashlib
import secrets
from datetime import timedelta

from fastapi import APIRouter, Cookie, Depends, HTTPException
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from . import ledger, robokassa
from .auth import SESSION_COOKIE, current_user, is_admin_email, require_admin
from .config import settings
from .db import get_db
from .models import (AdminEmail, AdminOtp, BillingLedger, ChatMessage, CostItem,
                     FaqEntry, Finding, News, Payment, Refund, Scan, Session,
                     UnansweredQuery, User, utcnow)

router = APIRouter(prefix="/admin", tags=["admin"], dependencies=[Depends(require_admin)])
gate = APIRouter(prefix="/admin/2fa", tags=["admin-2fa"])   # БЕЗ require_admin — это вход в админку
public = APIRouter(tags=["news"])


def _seed_admins(db: DbSession) -> None:
    """Бутстрап: если таблица admin_emails пуста — заносим settings.admin_emails (owner)."""
    if db.scalar(select(func.count(AdminEmail.id))) == 0:
        for e in {x.strip().lower() for x in settings.admin_emails.split(",") if x.strip()}:
            db.add(AdminEmail(email=e))
        db.commit()


# ── 2FA-вход в админку (OTP на admin-email) ──────────────────────────────────
class OtpRequest(BaseModel):
    email: EmailStr


class OtpVerify(BaseModel):
    email: EmailStr
    code: str = Field(min_length=4, max_length=8)


def _hash(code: str) -> str:
    return hashlib.sha256(code.encode()).hexdigest()


@gate.post("/request")
def otp_request(body: OtpRequest, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
    """Запросить OTP на admin-email. Всегда 200 (не раскрываем, админ ли email). Код — только на почту."""
    _seed_admins(db)
    email = body.email.lower()
    if is_admin_email(db, email):
        code = f"{secrets.randbelow(1_000_000):06d}"
        db.add(AdminOtp(email=email, code_hash=_hash(code), expires_at=utcnow() + timedelta(minutes=10)))
        db.commit()
        from . import emails
        try: emails.send_admin_otp(email, code)
        except Exception as e: print(f"[admin-otp send failed] {email}: {e}")
        if not settings.email_enabled:
            print(f"[admin-otp] {email} -> {code}")     # dev/нет почты
        resp = {"ok": True, "message": "Если email — администратора, код отправлен на почту"}
        if not settings.is_prod:
            resp["dev_code"] = code                     # только dev — для тестов
        return resp
    return {"ok": True, "message": "Если email — администратора, код отправлен на почту"}


@gate.post("/verify")
def otp_verify(body: OtpVerify, rt_session: str | None = Cookie(default=None, alias=SESSION_COOKIE),
               user: User = Depends(current_user), db: DbSession = Depends(get_db)):
    """Проверить OTP → пометить ТЕКУЩУЮ сессию как admin-verified (2FA пройдена)."""
    email = body.email.lower()
    if not is_admin_email(db, email):
        raise HTTPException(status_code=403, detail="Email не в списке администраторов")
    otp = db.scalar(select(AdminOtp).where(AdminOtp.email == email, AdminOtp.used_at.is_(None))
                    .order_by(AdminOtp.id.desc()))
    if otp is None or otp.expires_at < utcnow():
        raise HTTPException(status_code=400, detail="Код не запрошен или истёк")
    if otp.attempts >= 5:
        raise HTTPException(status_code=429, detail="Слишком много попыток — запроси новый код")
    otp.attempts += 1
    if _hash(body.code.strip()) != otp.code_hash:
        db.commit()
        raise HTTPException(status_code=400, detail="Неверный код")
    otp.used_at = utcnow()
    sess = db.get(Session, rt_session) if rt_session else None
    if sess is None:
        raise HTTPException(status_code=401, detail="Нет сессии")
    sess.admin_verified_at = utcnow()
    sess.admin_verified_email = email
    db.commit()
    return {"ok": True, "admin_verified": True}


# ── Управление админ-почтами ─────────────────────────────────────────────────
class AdminEmailIn(BaseModel):
    email: EmailStr


@router.get("/admins")
def list_admins(db: DbSession = Depends(get_db)):
    _seed_admins(db)
    rows = db.scalars(select(AdminEmail).order_by(AdminEmail.id)).all()
    return [{"id": a.id, "email": a.email, "created_at": a.created_at.isoformat() if a.created_at else None} for a in rows]


@router.post("/admins")
def add_admin(body: AdminEmailIn, db: DbSession = Depends(get_db)):
    email = body.email.lower()
    if db.scalar(select(AdminEmail).where(AdminEmail.email == email)):
        return {"ok": True, "already": True}
    db.add(AdminEmail(email=email)); db.commit()
    return {"ok": True, "email": email}


@router.delete("/admins/{admin_id}")
def remove_admin(admin_id: int, sess: Session = Depends(require_admin), db: DbSession = Depends(get_db)):
    a = db.get(AdminEmail, admin_id)
    if a is None:
        raise HTTPException(status_code=404, detail="Не найдено")
    if db.scalar(select(func.count(AdminEmail.id))) <= 1:
        raise HTTPException(status_code=400, detail="Нельзя удалить последнего администратора")
    if a.email == sess.admin_verified_email:
        raise HTTPException(status_code=400, detail="Нельзя удалить себя (текущего админа)")
    db.delete(a); db.commit()
    return {"ok": True}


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
    # доход за текущий месяц (пополнения с начала месяца)
    month_start = utcnow().replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    income_month = int(db.scalar(select(func.coalesce(func.sum(BillingLedger.delta_kopecks), 0))
                                 .where(BillingLedger.reason == "topup", BillingLedger.delta_kopecks > 0,
                                        BillingLedger.created_at >= month_start)) or 0)
    # расход из статей затрат (задаются в админке), приведённый к ЕДИНОМУ ЗНАМЕНАТЕЛЮ — за день.
    import calendar
    now = utcnow()
    days_in_month = calendar.monthrange(now.year, now.month)[1]      # по внутренним часам системы
    sum_month = int(db.scalar(select(func.coalesce(func.sum(CostItem.amount_kopecks), 0))
                              .where(CostItem.active.is_(True), CostItem.period == "month")) or 0)
    sum_hour = int(db.scalar(select(func.coalesce(func.sum(CostItem.amount_kopecks), 0))
                             .where(CostItem.active.is_(True), CostItem.period == "hour")) or 0)   # ставка ₽/час
    costs_once = int(db.scalar(select(func.coalesce(func.sum(CostItem.amount_kopecks), 0))
                               .where(CostItem.active.is_(True), CostItem.period == "once")) or 0)
    # помесячные → /дней в месяце; почасовые → ×24 (always-on ресурс, напр. GPU) → руб/день
    outcome_day = round(sum_month / days_in_month + sum_hour * 24)
    outcome_month = round(outcome_day * days_in_month)              # месячный эквивалент (вкл. почасовые)
    income_day = round(income_month / now.day) if now.day else income_month   # средний доход/день в этом месяце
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
        "money": {"revenue_total_kopecks": revenue, "spent_by_users_kopecks": spent,
                  "balance_total_kopecks": balance_total,
                  "income_month_kopecks": income_month, "income_day_kopecks": income_day,
                  "outcome_month_kopecks": outcome_month, "outcome_day_kopecks": outcome_day,
                  "profit_month_kopecks": income_month - outcome_month,
                  "profit_day_kopecks": income_day - outcome_day, "costs_once_kopecks": costs_once},
    }


# ── Статьи затрат (P&L) ──────────────────────────────────────────────────────
class CostIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    amount_kopecks: int = Field(ge=0, le=100_000_000_00)
    period: str = "month"       # month | once
    category: str | None = None
    active: bool = True


def _cost_dict(c: CostItem) -> dict:
    return {"id": c.id, "name": c.name, "amount_kopecks": c.amount_kopecks, "period": c.period,
            "category": c.category, "active": c.active}


@router.get("/costs")
def list_costs(db: DbSession = Depends(get_db)):
    rows = db.scalars(select(CostItem).order_by(CostItem.id.desc())).all()
    return [_cost_dict(c) for c in rows]


@router.post("/costs")
def create_cost(body: CostIn, db: DbSession = Depends(get_db)):
    if body.period not in ("month", "once", "hour"):
        raise HTTPException(status_code=422, detail="period: month | once | hour")
    c = CostItem(name=body.name.strip(), amount_kopecks=body.amount_kopecks, period=body.period,
                 category=(body.category or "").strip() or None, active=body.active)
    db.add(c); db.commit(); db.refresh(c)
    return _cost_dict(c)


@router.patch("/costs/{cost_id}")
def update_cost(cost_id: int, body: CostIn, db: DbSession = Depends(get_db)):
    c = db.get(CostItem, cost_id)
    if c is None:
        raise HTTPException(status_code=404, detail="Статья не найдена")
    c.name, c.amount_kopecks, c.period = body.name.strip(), body.amount_kopecks, body.period
    c.category = (body.category or "").strip() or None
    c.active = body.active
    db.commit(); db.refresh(c)
    return _cost_dict(c)


@router.delete("/costs/{cost_id}")
def delete_cost(cost_id: int, db: DbSession = Depends(get_db)):
    c = db.get(CostItem, cost_id)
    if c is not None:
        db.delete(c); db.commit()
    return {"ok": True}


@router.get("/users")
def list_users(db: DbSession = Depends(get_db)):
    """Список юзеров с балансом/активностью."""
    rows = db.scalars(select(User).order_by(User.id.desc()).limit(200)).all()
    scan_counts = dict(db.execute(select(Scan.user_id, func.count(Scan.id)).group_by(Scan.user_id)).all())
    return [{"id": u.id, "email": u.email, "balance_kopecks": u.balance_kopecks,
             "github_login": u.github_login, "role": u.role, "scans": scan_counts.get(u.id, 0),
             "created_at": u.created_at.isoformat() if u.created_at else None,
             "is_admin": settings.is_admin(u.email) or u.role == "admin"} for u in rows]


@router.delete("/users/{user_id}")
def delete_user(user_id: int, sess: Session = Depends(require_admin), db: DbSession = Depends(get_db)):
    """Удалить юзера и ВСЕ его данные (чистка мёртвых душ). Каскад вручную (FK-safe order). Админа удалить нельзя."""
    from sqlalchemy import delete as sa_delete
    from .models import (BillingLedger, BlackboxFinding, BlackboxScan, ChatMessage, Domain,
                         DomainAddon, Finding, FindingHistory, MagicToken, Payment, Repo,
                         RepoAddon, Refund, Scan)
    u = db.get(User, user_id)
    if not u:
        raise HTTPException(status_code=404, detail="Юзер не найден")
    if settings.is_admin(u.email) or u.role == "admin":
        raise HTTPException(status_code=403, detail="Нельзя удалить админа — снимите права сначала")
    scan_ids = list(db.scalars(select(Scan.id).where(Scan.user_id == user_id)).all())
    repo_ids = list(db.scalars(select(Repo.id).where(Repo.user_id == user_id)).all())
    bb_ids = list(db.scalars(select(BlackboxScan.id).where(BlackboxScan.user_id == user_id)).all())
    if scan_ids:
        db.execute(sa_delete(Finding).where(Finding.scan_id.in_(scan_ids)))
    if repo_ids:
        db.execute(sa_delete(RepoAddon).where(RepoAddon.repo_id.in_(repo_ids)))
    if bb_ids:
        db.execute(sa_delete(BlackboxFinding).where(BlackboxFinding.scan_id.in_(bb_ids)))
    # FK-safe: сперва дети доменов (blackbox_scans, domain_addons), потом сами домены
    for Model in (FindingHistory, Scan, BlackboxScan, DomainAddon, Repo, BillingLedger,
                  Payment, Refund, Domain, Session, MagicToken, ChatMessage):
        db.execute(sa_delete(Model).where(Model.user_id == user_id))
    email = u.email
    db.delete(u)
    db.commit()
    return {"ok": True, "deleted": email, "scans": len(scan_ids), "repos": len(repo_ids)}


@router.get("/cohorts")
def cohorts(db: DbSession = Depends(get_db)):
    """Engagement: DAU/WAU/MAU + retention по когортам регистрации (неделя) + 30д-churn.
    Сигнал активности = логин-сессии ∪ сканы (иначе «мёртвая душа» без активности не отличима)."""
    from collections import defaultdict
    from datetime import timedelta
    from .models import utcnow
    now = utcnow()
    ev = []                                      # (user_id, ts) события активности
    ev += db.execute(select(Session.user_id, Session.created_at)).all()
    ev += db.execute(select(Scan.user_id, Scan.created_at)).all()
    ev = [(uid, ts) for uid, ts in ev if uid and ts]

    def active_within(days):
        cut = now - timedelta(days=days)
        return len({uid for uid, ts in ev if ts >= cut})

    acts = defaultdict(set)
    for uid, ts in ev:
        acts[uid].add(ts.date())

    coh = defaultdict(list)
    for u in db.scalars(select(User)).all():
        if u.created_at:
            coh[u.created_at.strftime("%G-нед%V")].append(u)
    cohort_rows = []
    for wk in sorted(coh):
        members = coh[wk]
        size = len(members)
        ret = []
        for w in range(4):                       # retention недель 0..3 с момента регистрации
            hit = sum(1 for u in members
                      if any((u.created_at.date() + timedelta(days=7 * w)) <= d
                             < (u.created_at.date() + timedelta(days=7 * (w + 1)))
                             for d in acts.get(u.id, ())))
            ret.append(round(100 * hit / size) if size else 0)
        cohort_rows.append({"cohort": wk, "size": size, "retention_pct": ret})

    prev = {uid for uid, ts in ev if (now - timedelta(days=60)) <= ts < (now - timedelta(days=30))}
    recent = {uid for uid, ts in ev if ts >= now - timedelta(days=30)}
    churn = round(100 * len(prev - recent) / len(prev)) if prev else 0
    return {"dau": active_within(1), "wau": active_within(7), "mau": active_within(30),
            "churn_30d_pct": churn, "cohorts": cohort_rows, "signal": "sessions+scans"}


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


# ── База знаний саппорт-бота (FAQ) ───────────────────────────────────────────
class FaqIn(BaseModel):
    question: str = Field(min_length=3)
    answer: str = Field(min_length=3)
    keywords: str | None = None
    active: bool = True


def _faq_dict(f: FaqEntry) -> dict:
    return {"id": f.id, "question": f.question, "answer": f.answer, "keywords": f.keywords,
            "votes_up": f.votes_up, "votes_down": f.votes_down, "source": f.source, "active": f.active,
            "created_at": f.created_at.isoformat() if f.created_at else None}


@router.get("/faq")
def list_faq(db: DbSession = Depends(get_db)):
    rows = db.scalars(select(FaqEntry).order_by(FaqEntry.id.desc()).limit(500)).all()
    return [_faq_dict(f) for f in rows]


@router.post("/faq")
def create_faq(body: FaqIn, db: DbSession = Depends(get_db)):
    f = FaqEntry(question=body.question.strip(), answer=body.answer.strip(),
                 keywords=(body.keywords or "").strip() or None, active=body.active, source="manual")
    db.add(f); db.commit(); db.refresh(f)
    return _faq_dict(f)


@router.patch("/faq/{faq_id}")
def update_faq(faq_id: int, body: FaqIn, db: DbSession = Depends(get_db)):
    f = db.get(FaqEntry, faq_id)
    if f is None:
        raise HTTPException(status_code=404, detail="Запись не найдена")
    f.question, f.answer = body.question.strip(), body.answer.strip()
    f.keywords = (body.keywords or "").strip() or None
    f.active = body.active
    f.embedding = None            # текст изменился → пересчитать эмбеддинг лениво
    db.commit(); db.refresh(f)
    return _faq_dict(f)


@router.delete("/faq/{faq_id}")
def delete_faq(faq_id: int, db: DbSession = Depends(get_db)):
    f = db.get(FaqEntry, faq_id)
    if f is not None:
        db.delete(f); db.commit()
    return {"ok": True}


# ── Очередь «без ответа» (хвост саппорта: человек/ЛЛМ → канон-ответ → в FAQ) ──
class ResolveIn(BaseModel):
    answer: str = Field(min_length=3)
    make_faq: bool = True        # завести канон-ответ в базу знаний


@router.get("/unanswered")
def list_unanswered(db: DbSession = Depends(get_db)):
    """Вопросы без ответа / с 👎, статус new первыми, по частоте."""
    rows = db.scalars(select(UnansweredQuery).order_by(
        (UnansweredQuery.status == "new").desc(), UnansweredQuery.count.desc(),
        UnansweredQuery.id.desc()).limit(300)).all()
    return [{"id": q.id, "question": q.question, "count": q.count, "status": q.status,
             "answer": q.answer, "created_at": q.created_at.isoformat() if q.created_at else None}
            for q in rows]


@router.post("/unanswered/{q_id}/resolve")
def resolve_unanswered(q_id: int, body: ResolveIn, db: DbSession = Depends(get_db)):
    """Закрыть вопрос: сохранить ответ и (опц.) завести FAQ-запись → пополнить базу знаний."""
    q = db.get(UnansweredQuery, q_id)
    if q is None:
        raise HTTPException(status_code=404, detail="Не найдено")
    q.answer = body.answer.strip()
    q.status = "answered"
    q.updated_at = utcnow()
    faq_id = None
    if body.make_faq:
        f = FaqEntry(question=q.question, answer=body.answer.strip(), source="unanswered")
        db.add(f); db.flush(); faq_id = f.id
    db.commit()
    return {"ok": True, "faq_id": faq_id}


@router.post("/unanswered/{q_id}/dismiss")
def dismiss_unanswered(q_id: int, db: DbSession = Depends(get_db)):
    q = db.get(UnansweredQuery, q_id)
    if q is not None:
        q.status = "dismissed"; q.updated_at = utcnow(); db.commit()
    return {"ok": True}


# ── Возвраты (оферта §5) ──────────────────────────────────────────────────────
class RefundIn(BaseModel):
    email: EmailStr
    amount_kopecks: int = Field(gt=0, le=100_000_000_00)
    reason: str = "unused_balance"        # unused_balance | our_fault | other
    kind: str = "money_out"               # balance_credit | money_out
    payment_id: int | None = None
    op_key: str | None = None             # OpKey операции (для авто-возврата через API)
    note: str | None = None


def _refund_dict(r: Refund, email: str | None = None) -> dict:
    return {"id": r.id, "user_id": r.user_id, "email": email, "payment_id": r.payment_id,
            "amount_kopecks": r.amount_kopecks, "reason": r.reason, "kind": r.kind,
            "status": r.status, "op_key": r.op_key, "rk_result": r.rk_result, "note": r.note,
            "admin_email": r.admin_email,
            "created_at": r.created_at.isoformat() if r.created_at else None,
            "done_at": r.done_at.isoformat() if r.done_at else None}


@router.get("/refunds/lookup")
def refund_lookup(email: str, db: DbSession = Depends(get_db)):
    """Данные для возврата: баланс юзера + его платежи (по email)."""
    user = db.scalar(select(User).where(User.email == email.lower().strip()))
    if user is None:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    pays = db.scalars(select(Payment).where(Payment.user_id == user.id).order_by(Payment.id.desc()).limit(50)).all()
    return {"user": {"id": user.id, "email": user.email, "balance_kopecks": user.balance_kopecks},
            "payments": [{"id": p.id, "amount_kopecks": p.amount_kopecks, "status": p.status,
                          "created_at": p.created_at.isoformat() if p.created_at else None} for p in pays]}


@router.get("/refunds")
def list_refunds(db: DbSession = Depends(get_db)):
    rows = db.scalars(select(Refund).order_by(Refund.id.desc()).limit(300)).all()
    emails = dict(db.execute(select(User.id, User.email)).all())
    return [_refund_dict(r, emails.get(r.user_id)) for r in rows]


@router.post("/refunds")
def create_refund(body: RefundIn, sess: Session = Depends(require_admin), db: DbSession = Depends(get_db)):
    """Провести возврат. balance_credit — зачисление на баланс (авто). money_out — деньги на карту/СБП:
    списываем с баланса и возвращаем через Robokassa API (если включён) либо помечаем «вручную в кабинете»."""
    user = db.scalar(select(User).where(User.email == body.email.lower().strip()))
    if user is None:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    if body.kind not in ("balance_credit", "money_out"):
        raise HTTPException(status_code=422, detail="kind: balance_credit | money_out")
    amt = body.amount_kopecks
    rf = Refund(user_id=user.id, payment_id=body.payment_id, amount_kopecks=amt,
                reason=body.reason, kind=body.kind, op_key=(body.op_key or "").strip() or None,
                note=(body.note or "").strip() or None, admin_email=sess.admin_verified_email)
    if body.kind == "balance_credit":
        ledger.apply(db, user, amt, reason="refund", ref="refund-credit")
        rf.status, rf.done_at, rf.rk_result = "done", utcnow(), "credited_to_balance"
    else:  # money_out — деньги уходят с платформы: сначала списываем с баланса
        if user.balance_kopecks < amt:
            raise HTTPException(status_code=400,
                                detail=f"Недостаточно на балансе: остаток {user.balance_kopecks/100:.2f}₽ < {amt/100:.2f}₽. "
                                       "Для возврата ранее списанного используйте «зачисление на баланс».")
        ledger.apply(db, user, -amt, reason="refund", ref="refund-out")
        res = robokassa.refund_operation(rf.op_key or "", amt)
        if res["ok"]:
            rf.status, rf.done_at, rf.rk_result = "done", utcnow(), res["detail"]
        else:
            rf.status, rf.rk_result = "manual", res["detail"]   # выполнить в кабинете Robokassa → отметить
    db.add(rf); db.commit(); db.refresh(rf)
    from . import emails
    try: emails.send_refund(user.email, amt, rf.kind, rf.status)
    except Exception as e: print(f"[refund email failed] {user.email}: {e}")
    return _refund_dict(rf, user.email)


@router.post("/refunds/{refund_id}/complete")
def complete_refund(refund_id: int, db: DbSession = Depends(get_db)):
    """Отметить ручной возврат выполненным (оператор провёл его в кабинете Robokassa)."""
    r = db.get(Refund, refund_id)
    if r is None:
        raise HTTPException(status_code=404, detail="Не найдено")
    if r.status not in ("manual", "processing"):
        raise HTTPException(status_code=400, detail="Возврат уже завершён или отклонён")
    r.status, r.done_at = "done", utcnow()
    r.rk_result = (r.rk_result or "") + " | выполнено вручную в кабинете"
    db.commit()
    return _refund_dict(r)


@router.post("/refunds/{refund_id}/reject")
def reject_refund(refund_id: int, db: DbSession = Depends(get_db)):
    """Отклонить незавершённый возврат. Для money_out возвращаем списанное на баланс."""
    r = db.get(Refund, refund_id)
    if r is None:
        raise HTTPException(status_code=404, detail="Не найдено")
    if r.status not in ("manual", "processing"):
        raise HTTPException(status_code=400, detail="Нельзя отклонить завершённый возврат")
    if r.kind == "money_out":
        user = db.get(User, r.user_id)
        if user:
            ledger.apply(db, user, r.amount_kopecks, reason="adjust", ref="refund-reject")
    r.status = "rejected"
    db.commit()
    return _refund_dict(r)


@public.get("/news")
def public_news(db: DbSession = Depends(get_db)):
    """Опубликованные новости для лендинга (без auth)."""
    rows = db.scalars(select(News).where(News.published.is_(True)).order_by(News.id.desc()).limit(12)).all()
    return {"items": [_news_dict(n) for n in rows]}
