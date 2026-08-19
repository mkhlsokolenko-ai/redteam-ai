"""Auth: passwordless magic-link (design S5).

Флоу: POST /auth/request{email} → письмо со ссылкой → GET /auth/verify?token= → сессия (httpOnly cookie).
ПДн: создание юзера = согласие на обработку (pdn_consent_at); фронт показывает галку перед запросом.
Dev без SMTP: ссылка логируется в консоль и (только ENV=dev) возвращается в ответе для тестов.
"""
import hashlib
import secrets
import uuid
from datetime import timedelta

from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response
from pydantic import BaseModel, EmailStr
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from .config import settings
from .db import get_db
from .models import ApiKey, MagicToken, Session, User, utcnow

router = APIRouter(prefix="/auth", tags=["auth"])

SESSION_COOKIE = "rt_session"
SESSION_TTL_DAYS = 30


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _send_magic_link(email: str, link: str) -> None:
    """Брендовое письмо со ссылкой входа. Без SMTP — emails.send залогирует."""
    from . import emails
    try:
        emails.send_magic_link(email, link)
    except Exception as e:
        print(f"[magic-link] отправка не удалась ({e}) — токен создан, ссылка ниже")
    if not settings.email_enabled:
        print(f"[magic-link] {email} -> {link}")   # dev/пока не настроена почта: ссылка в лог


class AuthRequest(BaseModel):
    email: EmailStr


@router.post("/request")
def request_link(body: AuthRequest, db: DbSession = Depends(get_db)):
    """Запросить вход. Всегда 200 (не раскрываем, есть ли юзер)."""
    email = body.email.lower()
    user = db.scalar(select(User).where(User.email == email))
    if user is None:
        user = User(email=email, pdn_consent_at=utcnow())  # регистрация = согласие на ПДн
        db.add(user)
        db.flush()

    raw = secrets.token_urlsafe(32)
    db.add(MagicToken(
        token_hash=_hash(raw),
        user_id=user.id,
        expires_at=utcnow() + timedelta(minutes=settings.magic_link_ttl_min),
    ))
    db.commit()

    # ссылка ведёт на фронт-страницу /enter, которая вызовет GET /auth/verify
    link = f"{settings.base_url}/enter?token={raw}"
    _send_magic_link(email, link)

    resp = {"ok": True, "message": "Ссылка отправлена на почту"}
    if not settings.is_prod:
        resp["dev_link"] = link  # только dev — для тестов
    return resp


@router.get("/verify")
def verify(token: str, response: Response, db: DbSession = Depends(get_db)):
    """Проверить magic-link → создать сессию (httpOnly cookie)."""
    mt = db.scalar(select(MagicToken).where(MagicToken.token_hash == _hash(token)))
    if mt is None or mt.used_at is not None or mt.expires_at < utcnow():
        raise HTTPException(status_code=400, detail="Ссылка недействительна или устарела")

    mt.used_at = utcnow()
    user = db.get(User, mt.user_id)
    user.email_verified = True
    new_session(db, user, response)
    return {"ok": True, "user": {"id": user.id, "email": user.email}}


def new_session(db: DbSession, user: User, response: Response) -> str:
    """Создать сессию + выставить httpOnly-куку. Возвращает session id. Коммитит."""
    sid = uuid.uuid4().hex + uuid.uuid4().hex
    db.add(Session(id=sid, user_id=user.id, expires_at=utcnow() + timedelta(days=SESSION_TTL_DAYS)))
    db.commit()
    response.set_cookie(SESSION_COOKIE, sid, max_age=SESSION_TTL_DAYS * 86400,
                        httponly=True, samesite="lax", secure=settings.is_prod)
    return sid


def current_user(
    rt_session: str | None = Cookie(default=None, alias=SESSION_COOKIE),
    db: DbSession = Depends(get_db),
) -> User:
    """Зависимость: текущий юзер по сессии-куке. 401 если нет/протухла."""
    if not rt_session:
        raise HTTPException(status_code=401, detail="Не авторизован")
    sess = db.get(Session, rt_session)
    if sess is None or sess.expires_at < utcnow():
        raise HTTPException(status_code=401, detail="Сессия истекла")
    return db.get(User, sess.user_id)


def optional_user(
    rt_session: str | None = Cookie(default=None, alias=SESSION_COOKIE),
    db: DbSession = Depends(get_db),
) -> User | None:
    """Как current_user, но без 401 — возвращает юзера, если сессия валидна, иначе None.
    Для эндпоинтов, работающих и для анонимов, и для залогиненных (напр. оценка приватного репо по токену)."""
    if not rt_session:
        return None
    sess = db.get(Session, rt_session)
    if sess is None or sess.expires_at < utcnow():
        return None
    return db.get(User, sess.user_id)


# ── API-ключи (CLI / хук / CI / MCP): авторизуют машинные сканы, привязывают к счёту ──
def user_by_api_key(db: DbSession, raw: str | None) -> User | None:
    """Резолв X-RT-Key → юзер (по sha256, не отозван). Обновляет last_used_at (коммит — у вызывающего)."""
    if not raw or not raw.startswith("rt_"):
        return None
    ak = db.scalar(select(ApiKey).where(ApiKey.key_hash == _hash(raw), ApiKey.revoked.is_(False)))
    if not ak:
        return None
    ak.last_used_at = utcnow()
    return db.get(User, ak.user_id)


class ApiKeyCreate(BaseModel):
    label: str | None = None


@router.post("/api-keys")
def create_api_key(body: ApiKeyCreate, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
    """Создать API-ключ. Плейнтекст возвращается ОДИН раз (храним только хэш). Лимит 10 активных."""
    active = db.scalar(select(func.count(ApiKey.id)).where(
        ApiKey.user_id == user.id, ApiKey.revoked.is_(False))) or 0
    if active >= 10:
        raise HTTPException(status_code=400, detail="Лимит 10 активных ключей — отзовите лишние")
    raw = "rt_" + secrets.token_urlsafe(32)
    ak = ApiKey(user_id=user.id, key_hash=_hash(raw), prefix=raw[:10],
                label=((body.label or "").strip()[:80] or None))
    db.add(ak); db.commit()
    return {"key": raw, "id": ak.id, "prefix": ak.prefix, "label": ak.label,
            "note": "Сохраните ключ — он показывается один раз. В CLI/CI/MCP: RT_KEY=<ключ>"}


@router.get("/api-keys")
def list_api_keys(user: User = Depends(current_user), db: DbSession = Depends(get_db)):
    rows = db.scalars(select(ApiKey).where(ApiKey.user_id == user.id, ApiKey.revoked.is_(False))
                      .order_by(ApiKey.id.desc())).all()
    return [{"id": k.id, "prefix": k.prefix, "label": k.label,
             "created_at": k.created_at.isoformat() if k.created_at else None,
             "last_used_at": k.last_used_at.isoformat() if k.last_used_at else None} for k in rows]


@router.delete("/api-keys/{key_id}")
def revoke_api_key(key_id: int, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
    ak = db.get(ApiKey, key_id)
    if not ak or ak.user_id != user.id:
        raise HTTPException(status_code=404, detail="Ключ не найден")
    ak.revoked = True; db.commit()
    return {"ok": True}


ADMIN_2FA_TTL_HOURS = 12


def is_admin_email(db: DbSession, email: str | None) -> bool:
    """Email в таблице admin_emails ИЛИ (бутстрап) в settings.admin_emails."""
    if not email:
        return False
    from .models import AdminEmail
    e = email.lower()
    if db.scalar(select(AdminEmail).where(AdminEmail.email == e)):
        return True
    return settings.is_admin(e)     # бутстрап пока таблица пустая


def require_admin(rt_session: str | None = Cookie(default=None, alias=SESSION_COOKIE),
                  db: DbSession = Depends(get_db)) -> Session:
    """Зависимость: доступ к админке ТОЛЬКО после 2FA (OTP на admin-email), не старше TTL,
    и подтверждённый email всё ещё в списке админов (удаление email мгновенно отзывает доступ)."""
    if not rt_session:
        raise HTTPException(status_code=401, detail="Не авторизован")
    sess = db.get(Session, rt_session)
    if sess is None or sess.expires_at < utcnow():
        raise HTTPException(status_code=401, detail="Сессия истекла")
    ok = (sess.admin_verified_at is not None
          and sess.admin_verified_at >= utcnow() - timedelta(hours=ADMIN_2FA_TTL_HOURS)
          and is_admin_email(db, sess.admin_verified_email))
    if not ok:
        raise HTTPException(status_code=403, detail="Требуется 2FA администратора")
    return sess


@router.post("/logout")
def logout(response: Response,
           rt_session: str | None = Cookie(default=None, alias=SESSION_COOKIE),
           db: DbSession = Depends(get_db)):
    if rt_session:
        sess = db.get(Session, rt_session)
        if sess:
            db.delete(sess)
            db.commit()
    response.delete_cookie(SESSION_COOKIE)
    return {"ok": True}


@router.get("/me")
def me(rt_session: str | None = Cookie(default=None, alias=SESSION_COOKIE),
       user: User = Depends(current_user), db: DbSession = Depends(get_db)):
    sess = db.get(Session, rt_session) if rt_session else None
    admin_2fa = bool(sess and sess.admin_verified_at
                     and sess.admin_verified_at >= utcnow() - timedelta(hours=ADMIN_2FA_TTL_HOURS)
                     and is_admin_email(db, sess.admin_verified_email))
    return {"id": user.id, "email": user.email, "phone": user.phone,
            "balance_kopecks": user.balance_kopecks, "email_verified": user.email_verified,
            "demo_used": user.demo_used,
            "has_report_logo": bool(user.report_logo),
            "telegram_connected": bool(user.telegram_chat_id),
            "github_login": user.github_login, "gitlab_login": user.gitlab_login, "role": user.role,
            "is_admin": is_admin_email(db, user.email), "admin_2fa": admin_2fa,
            "pdn_consent_at": user.pdn_consent_at.isoformat() if user.pdn_consent_at else None,
            "created_at": user.created_at.isoformat() if user.created_at else None}


# ── Co-branding: логотип клиента в шапке PDF-отчёта (data:image/... URI, хранится в БД) ──
REPORT_LOGO_MAX = 400_000  # ~300 КБ картинки в base64; хватает для логотипа, не раздувает БД


class ReportLogoIn(BaseModel):
    logo: str | None = None   # data:image/png|jpeg|svg+xml;base64,... или null для сброса


@router.get("/report-logo")
def get_report_logo(user: User = Depends(current_user)):
    return {"logo": user.report_logo}


@router.post("/report-logo")
def set_report_logo(body: ReportLogoIn, user: User = Depends(current_user), db: DbSession = Depends(get_db)):
    logo = (body.logo or "").strip()
    if not logo:
        user.report_logo = None                       # сброс к дефолтному брендингу
    else:
        if not logo.startswith("data:image/"):
            raise HTTPException(status_code=400, detail="Ожидается data:image/... (PNG, JPEG или SVG)")
        if len(logo) > REPORT_LOGO_MAX:
            raise HTTPException(status_code=400, detail="Логотип слишком большой — до 300 КБ")
        user.report_logo = logo
    db.commit()
    return {"ok": True, "has_report_logo": bool(user.report_logo)}
