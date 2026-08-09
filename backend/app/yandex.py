"""Яндекс ID OAuth: вход через Яндекс (design «Вход · GitHub App / почта / Яндекс ID»).

Флоу: /auth/yandex → Яндекс authorize → /auth/yandex/callback (обмен code→token,
login.yandex.ru/info→email, вход/регистрация) → редирект в «Мои репозитории».
Яндекс — только вход (не источник репозиториев), поэтому токен не храним.
"""
import secrets
import urllib.parse

import httpx
from fastapi import APIRouter, Cookie, Depends, HTTPException, Response
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from .auth import new_session
from .config import settings
from .db import get_db
from .models import User, utcnow

router = APIRouter(tags=["yandex"])
YA_AUTH = "https://oauth.yandex.ru/authorize"
YA_TOKEN = "https://oauth.yandex.ru/token"
YA_INFO = "https://login.yandex.ru/info"


@router.get("/auth/yandex")
def yandex_start():
    if not settings.yandex_client_id:
        raise HTTPException(status_code=503, detail="Вход через Яндекс ID не настроен")
    state = secrets.token_urlsafe(16)
    params = urllib.parse.urlencode({
        "response_type": "code",
        "client_id": settings.yandex_client_id,
        "redirect_uri": f"{settings.base_url}/auth/yandex/callback",
        "state": state,
    })
    r = RedirectResponse(f"{YA_AUTH}?{params}")
    r.set_cookie("ya_state", state, max_age=600, httponly=True, samesite="lax", secure=settings.is_prod)
    return r


@router.get("/auth/yandex/callback")
def yandex_callback(code: str, state: str,
                    ya_state: str | None = Cookie(default=None),
                    db: DbSession = Depends(get_db)):
    if not ya_state or state != ya_state:
        raise HTTPException(status_code=400, detail="Неверный state (CSRF)")
    tr = httpx.post(YA_TOKEN, timeout=20, data={
        "grant_type": "authorization_code", "code": code,
        "client_id": settings.yandex_client_id, "client_secret": settings.yandex_client_secret})
    token = tr.json().get("access_token")
    if not token:
        raise HTTPException(status_code=400, detail="Яндекс не выдал токен")
    info = httpx.get(YA_INFO, params={"format": "json"},
                     headers={"Authorization": f"OAuth {token}"}, timeout=20).json()
    email = (info.get("default_email") or "").lower()
    login = info.get("login")
    if not email:
        email = f"{info.get('id') or login}@yandex-noreply.ru"

    user = db.scalar(select(User).where(User.email == email))
    if user is None:
        user = User(email=email, email_verified=True, pdn_consent_at=utcnow())
        db.add(user); db.flush()
    user.email_verified = True
    resp = RedirectResponse(f"{settings.base_url}/?yandex=connected")
    new_session(db, user, resp)
    return resp
