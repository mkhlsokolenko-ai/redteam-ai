"""GitLab OAuth: вход через GitLab + список проектов (аналогично GitHub-флоу).

Флоу: /auth/gitlab → GitLab authorize → /auth/gitlab/callback (обмен code→token, вход/регистрация,
сохраняем gitlab_token) → редирект в кабинет. /gitlab/repos — проекты юзера.
Требует GitLab OAuth-приложение (gitlab.com → Preferences → Applications):
  redirect_uri = {base_url}/auth/gitlab/callback, scopes = read_user read_api read_repository,
  GITLAB_CLIENT_ID / GITLAB_CLIENT_SECRET в .env на app-tier.
"""
import secrets
import urllib.parse

import httpx
from fastapi import APIRouter, Cookie, Depends, HTTPException
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from .auth import SESSION_COOKIE, current_user, new_session
from .config import settings
from .db import get_db
from .models import Session, User, utcnow

router = APIRouter(tags=["gitlab"])
GL_AUTH = "https://gitlab.com/oauth/authorize"
GL_TOKEN = "https://gitlab.com/oauth/token"
GL_API = "https://gitlab.com/api/v4"
GL_SCOPE = "read_user read_api read_repository"          # login + список проектов + клон приватных


@router.get("/auth/gitlab")
def gitlab_start():
    if not settings.gitlab_client_id:
        raise HTTPException(status_code=503, detail="GitLab-вход не настроен")
    state = secrets.token_urlsafe(16)
    params = urllib.parse.urlencode({
        "client_id": settings.gitlab_client_id,
        "redirect_uri": f"{settings.base_url}/auth/gitlab/callback",
        "response_type": "code",
        "scope": GL_SCOPE,
        "state": state,
    })
    r = RedirectResponse(f"{GL_AUTH}?{params}")
    r.set_cookie("gl_state", state, max_age=600, httponly=True, samesite="lax", secure=settings.is_prod)
    return r


@router.get("/auth/gitlab/callback")
def gitlab_callback(code: str, state: str,
                    gl_state: str | None = Cookie(default=None),
                    rt_session: str | None = Cookie(default=None, alias=SESSION_COOKIE),
                    db: DbSession = Depends(get_db)):
    if not gl_state or state != gl_state:
        raise HTTPException(status_code=400, detail="Неверный state (CSRF)")
    # обмен code → access_token (GitLab требует grant_type=authorization_code)
    tr = httpx.post(GL_TOKEN, timeout=20, data={
        "client_id": settings.gitlab_client_id, "client_secret": settings.gitlab_client_secret,
        "code": code, "grant_type": "authorization_code",
        "redirect_uri": f"{settings.base_url}/auth/gitlab/callback"})
    token = tr.json().get("access_token")
    if not token:
        raise HTTPException(status_code=400, detail="GitLab не выдал токен")
    gl = httpx.get(f"{GL_API}/user", headers={"Authorization": f"Bearer {token}"}, timeout=20).json()
    login = gl.get("username")
    email = gl.get("email") or gl.get("public_email")
    if not email:
        email = f"{login}@users.noreply.gitlab.com"

    # активная сессия (magic-link/Яндекс/GitHub) → ПРИВЯЗЫВАЕМ GitLab к тому же аккаунту, не плодим новый
    user = None
    if rt_session:
        sess = db.get(Session, rt_session)
        if sess is not None and sess.expires_at >= utcnow():
            user = db.get(User, sess.user_id)
    if user is None:
        user = db.scalar(select(User).where(User.email == email.lower())) \
            or db.scalar(select(User).where(User.gitlab_login == login))
    if user is None:
        user = User(email=email.lower(), email_verified=True, pdn_consent_at=utcnow())
        db.add(user); db.flush()
    user.gitlab_login = login
    user.gitlab_token = token
    user.email_verified = True
    resp = RedirectResponse(f"{settings.base_url}/?gitlab=connected")
    new_session(db, user, resp)                          # сессия + кука на redirect-ответе
    return resp


@router.get("/gitlab/repos")
def list_gitlab_repos(user: User = Depends(current_user)):
    """Проекты пользователя из GitLab (по членству), формат как /repos (GitHub) — для единого UI."""
    if not user.gitlab_token:
        raise HTTPException(status_code=400, detail="Сначала подключи GitLab")
    h = {"Authorization": f"Bearer {user.gitlab_token}"}
    out, page = [], 1
    while page <= 5:                                      # до 500 проектов
        r = httpx.get(f"{GL_API}/projects?membership=true&per_page=100&order_by=last_activity_at&page={page}",
                      headers=h, timeout=20)
        if r.status_code != 200:
            break
        batch = r.json()
        if not batch:
            break
        for p in batch:
            out.append({"full_name": p.get("path_with_namespace"), "private": p.get("visibility") != "public",
                        "language": None, "html_url": p.get("web_url"),
                        "pushed_at": p.get("last_activity_at")})
        if len(batch) < 100:
            break
        page += 1
    return {"gitlab_login": user.gitlab_login, "count": len(out), "repos": out}
