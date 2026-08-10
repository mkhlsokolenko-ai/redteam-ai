"""GitHub OAuth: вход через GitHub + список всех репозиториев пользователя (design «Продолжить с GitHub»).

Флоу: /auth/github → GitHub authorize → /auth/github/callback (обмен code→token, вход/регистрация,
сохраняем github_token) → редирект в кабинет. /repos — список репо юзера по его токену.
"""
import secrets
import urllib.parse

import httpx
from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from .auth import SESSION_COOKIE, current_user, new_session
from .config import settings
from .db import get_db
from .models import Session, User, utcnow

router = APIRouter(tags=["github"])
GH_AUTH = "https://github.com/login/oauth/authorize"
GH_TOKEN = "https://github.com/login/oauth/access_token"
GH_API = "https://api.github.com"


@router.get("/auth/github")
def github_start(response: Response):
    if not settings.github_client_id:
        raise HTTPException(status_code=503, detail="GitHub-вход не настроен")
    state = secrets.token_urlsafe(16)
    params = urllib.parse.urlencode({
        "client_id": settings.github_client_id,
        "redirect_uri": f"{settings.base_url}/auth/github/callback",
        "scope": "repo read:user user:email",
        "state": state,
    })
    r = RedirectResponse(f"{GH_AUTH}?{params}")
    r.set_cookie("gh_state", state, max_age=600, httponly=True, samesite="lax", secure=settings.is_prod)
    return r


@router.get("/auth/github/callback")
def github_callback(code: str, state: str, response: Response,
                    gh_state: str | None = Cookie(default=None),
                    rt_session: str | None = Cookie(default=None, alias=SESSION_COOKIE),
                    db: DbSession = Depends(get_db)):
    if not gh_state or state != gh_state:
        raise HTTPException(status_code=400, detail="Неверный state (CSRF)")
    # обмен code → access_token
    tr = httpx.post(GH_TOKEN, headers={"Accept": "application/json"}, timeout=20, data={
        "client_id": settings.github_client_id, "client_secret": settings.github_client_secret,
        "code": code, "redirect_uri": f"{settings.base_url}/auth/github/callback"})
    token = tr.json().get("access_token")
    if not token:
        raise HTTPException(status_code=400, detail="GitHub не выдал токен")
    h = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}
    gh = httpx.get(f"{GH_API}/user", headers=h, timeout=20).json()
    login = gh.get("login")
    email = gh.get("email")
    if not email:                                    # почта скрыта → берём primary verified
        for e in httpx.get(f"{GH_API}/user/emails", headers=h, timeout=20).json():
            if e.get("primary") and e.get("verified"):
                email = e["email"]; break
    if not email:
        email = f"{login}@users.noreply.github.com"

    # Если уже есть активная сессия (вошёл через magic-link/Яндекс) — ПРИВЯЗЫВАЕМ GitHub к тому же
    # аккаунту (не создаём новый и не переключаем). Иначе — вход/регистрация по GitHub-почте.
    user = None
    if rt_session:
        sess = db.get(Session, rt_session)
        if sess is not None and sess.expires_at >= utcnow():
            user = db.get(User, sess.user_id)
    if user is None:
        user = db.scalar(select(User).where(User.email == email.lower())) \
            or db.scalar(select(User).where(User.github_login == login))
    if user is None:
        user = User(email=email.lower(), email_verified=True, pdn_consent_at=utcnow())
        db.add(user); db.flush()
    user.github_login = login
    user.github_token = token
    user.email_verified = True
    resp = RedirectResponse(f"{settings.base_url}/?github=connected")
    new_session(db, user, resp)                      # сессия + кука на redirect-ответе
    return resp


@router.get("/repos")
def list_github_repos(user: User = Depends(current_user)):
    """Список всех репозиториев пользователя из GitHub (публичные + приватные по scope)."""
    if not user.github_token:
        raise HTTPException(status_code=400, detail="Сначала подключи GitHub")
    h = {"Authorization": f"Bearer {user.github_token}", "Accept": "application/vnd.github+json"}
    out, page = [], 1
    while page <= 5:                                 # до 500 репо
        r = httpx.get(f"{GH_API}/user/repos?per_page=100&sort=updated&page={page}", headers=h, timeout=20)
        if r.status_code != 200:
            break
        batch = r.json()
        if not batch:
            break
        for repo in batch:
            out.append({"full_name": repo["full_name"], "private": repo["private"],
                        "language": repo.get("language"), "html_url": repo["html_url"],
                        "pushed_at": repo.get("pushed_at")})
        if len(batch) < 100:
            break
        page += 1
    return {"github_login": user.github_login, "count": len(out), "repos": out}
