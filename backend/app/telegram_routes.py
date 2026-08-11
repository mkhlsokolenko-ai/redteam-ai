"""HTTP-роуты Telegram: вебхук (Telegram → мы) + привязка аккаунта (кабинет → deep-link)."""
from fastapi import APIRouter, Depends, Header, HTTPException, Request
from sqlalchemy.orm import Session as DbSession

from . import telegram
from .auth import current_user
from .config import settings
from .db import get_db
from .models import User

router = APIRouter(prefix="/telegram", tags=["telegram"])


@router.post("/webhook")
async def webhook(request: Request, db: DbSession = Depends(get_db),
                  x_telegram_bot_api_secret_token: str | None = Header(default=None)):
    """Приём апдейтов от Telegram. Проверяем secret-token, если задан."""
    if settings.telegram_webhook_secret and x_telegram_bot_api_secret_token != settings.telegram_webhook_secret:
        raise HTTPException(status_code=403, detail="bad secret")
    try:
        update = await request.json()
    except Exception:
        return {"ok": True}
    try:
        telegram.handle_update(db, update)
    except Exception as e:  # вебхук всегда 200, иначе Telegram ретраит
        print(f"[telegram webhook] {e}")
    return {"ok": True}


@router.post("/bind-link")
def bind_link(db: DbSession = Depends(get_db), user: User = Depends(current_user)):
    """Сгенерировать deep-link для привязки Telegram текущего пользователя."""
    if not settings.telegram_enabled:
        raise HTTPException(status_code=503, detail="Telegram-уведомления пока не подключены")
    link = telegram.make_bind_link(db, user)
    return {"link": link, "bot": settings.telegram_bot_username}


@router.get("/status")
def status(user: User = Depends(current_user)):
    """Подключён ли Telegram у текущего пользователя (для кабинета)."""
    return {"enabled": settings.telegram_enabled, "connected": bool(user.telegram_chat_id)}


@router.post("/unbind")
def unbind(db: DbSession = Depends(get_db), user: User = Depends(current_user)):
    user.telegram_chat_id = None
    user.telegram_bind_token = None
    db.commit()
    return {"ok": True, "connected": False}
