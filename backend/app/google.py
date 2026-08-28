"""Google OAuth: вход через Google (design «Вход · GitHub / GitLab / почта / Яндекс / Google»).

Флоу: /auth/google → Google authorize → /auth/google/callback (обмен code→token,
userinfo→email, вход/регистрация/линковка) → редирект в «Мои репозитории».
Google — только вход (не источник репозиториев), поэтому токен не храним (как Яндекс).

Настройка (Google Cloud Console → APIs & Services → Credentials → OAuth client ID, тип Web):
  Authorized redirect URI: {base_url}/auth/google/callback
  scopes: openid email profile
  env: GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET
"""
import secrets
import urllib.parse

import httpx
from fastapi import APIRouter, Cookie, Depends, HTTPException
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from .auth import new_session, optional_user
from .config import settings
from .db import get_db
from .models import User, utcnow

router = APIRouter(tags=["google"])
GG_AUTH = "https://accounts.google.com/o/oauth2/v2/auth"
GG_TOKEN = "https://oauth2.googleapis.com/token"
GG_INFO = "https://www.googleapis.com/oauth2/v3/userinfo"


@router.get("/auth/google")
def google_start():
    if not settings.google_client_id:
        raise HTTPException(status_code=503, detail="Вход через Google не настроен")
    state = secrets.token_urlsafe(16)
    params = urllib.parse.urlencode({
        "response_type": "code",
        "client_id": settings.google_client_id,
        "redirect_uri": f"{settings.base_url}/auth/google/callback",
        "scope": "openid email profile",
        "state": state,
        "access_type": "online",
        "prompt": "select_account",
    })
    r = RedirectResponse(f"{GG_AUTH}?{params}")
    r.set_cookie("gg_state", state, max_age=600, httponly=True, samesite="lax", secure=settings.is_prod)
    return r


@router.get("/auth/google/callback")
def google_callback(code: str, state: str,
                    gg_state: str | None = Cookie(default=None),
                    db: DbSession = Depends(get_db),
                    linked: User | None = Depends(optional_user)):
    if not gg_state or state != gg_state:
        raise HTTPException(status_code=400, detail="Неверный state (CSRF)")
    tr = httpx.post(GG_TOKEN, timeout=20, data={
        "grant_type": "authorization_code", "code": code,
        "client_id": settings.google_client_id, "client_secret": settings.google_client_secret,
        "redirect_uri": f"{settings.base_url}/auth/google/callback"})
    token = tr.json().get("access_token")
    if not token:
        raise HTTPException(status_code=400, detail="Google не выдал токен")
    info = httpx.get(GG_INFO, headers={"Authorization": f"Bearer {token}"}, timeout=20).json()
    email = (info.get("email") or "").lower()
    if not email:
        raise HTTPException(status_code=400, detail="Google не вернул email")
    verified = bool(info.get("email_verified", True))

    # Линковка: если пользователь уже вошёл (сессия) — привязываем Google к текущему аккаунту,
    # не плодим дубль (как github/gitlab). Иначе — вход/регистрация по email.
    if linked is not None:
        linked.email_verified = linked.email_verified or verified
        resp = RedirectResponse(f"{settings.base_url}/?google=connected")
        new_session(db, linked, resp)
        return resp

    user = db.scalar(select(User).where(User.email == email))
    if user is None:
        user = User(email=email, email_verified=verified, pdn_consent_at=utcnow())
        db.add(user); db.flush()
    if verified:
        user.email_verified = True
    resp = RedirectResponse(f"{settings.base_url}/?google=connected")
    new_session(db, user, resp)
    return resp
