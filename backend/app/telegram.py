"""Telegram-уведомления мониторинга.

Токен от @BotFather → settings.telegram_bot_token (.env). Пока пуст — модуль спит
(все функции — no-op), фича «мониторинг в Telegram» неактивна.

Привязка (боты не могут писать по @username — нужен chat_id):
  1. Пользователь в кабинете жмёт «Подключить Telegram» → генерим одноразовый bind-token,
     кладём в User.telegram_bind_token, отдаём deep-link t.me/<bot>?start=<token>.
  2. Пользователь открывает ссылку и жмёт Start → Telegram шлёт «/start <token>» на вебхук.
  3. Вебхук находит юзера по bind-token → сохраняет chat_id, гасит bind-token, отвечает «✅».

Egress: Timeweb (RU-IP) часто блокирует api.telegram.org — при заданном прокси
(unione_proxy, SOCKS сквозь не-RU бокс) идём через него, как и почта.
"""
import secrets

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from .config import settings
from .models import User

API = "https://api.telegram.org"


def _proxy():
    # тот же не-RU SOCKS, что и для почты (api.telegram.org недоступен с RU-IP Timeweb)
    return settings.unione_proxy or None


def _api(method: str, payload: dict) -> dict | None:
    if not settings.telegram_bot_token:
        return None
    try:
        with httpx.Client(timeout=15, proxy=_proxy()) as c:
            r = c.post(f"{API}/bot{settings.telegram_bot_token}/{method}", json=payload)
            data = r.json()
            if not data.get("ok"):
                print(f"[telegram {method}] not ok: {str(data)[:200]}")
            return data
    except Exception as e:
        print(f"[telegram {method}] error: {e}")
        return None


def send(chat_id: str, text: str) -> bool:
    """Отправить сообщение в чат. HTML-разметка, без web-preview."""
    if not (settings.telegram_enabled and chat_id):
        return False
    data = _api("sendMessage", {"chat_id": chat_id, "text": text,
                                "parse_mode": "HTML", "disable_web_page_preview": True})
    return bool(data and data.get("ok"))


def send_buttons(chat_id: str, text: str, rows: list) -> bool:
    """Сообщение с inline-кнопками. rows = [[{text,url}], ...] (каждый список = строка кнопок)."""
    if not (settings.telegram_enabled and chat_id):
        return False
    data = _api("sendMessage", {"chat_id": chat_id, "text": text, "parse_mode": "HTML",
                                "disable_web_page_preview": True,
                                "reply_markup": {"inline_keyboard": rows}})
    return bool(data and data.get("ok"))


def notify_user(user: User, text: str) -> bool:
    """Уведомить пользователя, если он привязал Telegram."""
    if not (settings.telegram_enabled and user and user.telegram_chat_id):
        return False
    return send(user.telegram_chat_id, text)


def make_bind_link(db: DbSession, user: User) -> str | None:
    """Сгенерировать deep-link для привязки Telegram (одноразовый bind-token)."""
    if not settings.telegram_enabled:
        return None
    token = secrets.token_urlsafe(18)
    user.telegram_bind_token = token
    db.commit()
    return f"https://t.me/{settings.telegram_bot_username}?start={token}"


def handle_update(db: DbSession, update: dict) -> None:
    """Обработать webhook-апдейт: /start <bind-token> → привязать chat_id к юзеру."""
    msg = update.get("message") or update.get("edited_message") or {}
    text = (msg.get("text") or "").strip()
    chat = msg.get("chat") or {}
    chat_id = chat.get("id")
    if not (text and chat_id):
        return
    cid = str(chat_id)
    cmd = text.split()[0].lower().split("@")[0]         # «/status@redteamtech_bot» → «/status»
    if cmd == "/start":
        parts = text.split(maxsplit=1)
        token = parts[1].strip() if len(parts) > 1 else ""
        if token:
            user = db.scalar(select(User).where(User.telegram_bind_token == token))
            if user:
                user.telegram_chat_id = cid
                user.telegram_bind_token = None
                db.commit()
                send(cid, "✅ <b>Telegram подключён.</b> Сюда будут приходить уведомления мониторинга red-team.tech.\n\n/help — команды.")
                return
            if db.scalar(select(User).where(User.telegram_chat_id == cid)):
                send(cid, "✅ <b>Вы уже подключены.</b> Уведомления приходят сюда. /help — команды.")
            else:
                send(cid, "⚠️ Ссылка привязки недействительна или устарела (она одноразовая). Возьмите новую в кабинете: Профиль → «Подключить Telegram».")
            return
        send(cid, "Привет! Это бот уведомлений <b>red-team.tech</b>. Чтобы подключить аккаунт — откройте «Подключить Telegram» в кабинете сканера.\n\n/status · /stop · /help")
    elif cmd == "/status":
        user = db.scalar(select(User).where(User.telegram_chat_id == cid))
        send(cid, f"✅ Подключено к <b>{user.email}</b>. Уведомления включены." if user
              else "❌ Не подключено. Откройте «Подключить Telegram» в кабинете red-team.tech.")
    elif cmd == "/stop":
        user = db.scalar(select(User).where(User.telegram_chat_id == cid))
        if user:
            user.telegram_chat_id = None
            db.commit()
            send(cid, "🔕 Отписано — уведомления больше не приходят. Снова подключить: «Подключить Telegram» в кабинете.")
        else:
            send(cid, "Вы и так не подписаны.")
    elif cmd == "/balance":
        user = db.scalar(select(User).where(User.telegram_chat_id == cid))
        if user:
            bal = f"{user.balance_kopecks / 100:,.0f}".replace(",", " ")
            send(cid, f"💰 Баланс: <b>{bal} ₽</b>")
        else:
            send(cid, "❌ Не подключено. «Подключить Telegram» в кабинете red-team.tech.")
    elif cmd == "/scans":
        import re as _re
        from sqlalchemy import func as _func
        from .models import Finding, Scan
        user = db.scalar(select(User).where(User.telegram_chat_id == cid))
        if not user:
            send(cid, "❌ Не подключено. «Подключить Telegram» в кабинете."); return
        rows = db.scalars(select(Scan).where(Scan.user_id == user.id).order_by(Scan.id.desc()).limit(5)).all()
        if not rows:
            send(cid, "Сканов пока нет — запусти скан в кабинете."); return
        lines = ["<b>Последние сканы:</b>"]
        for s in rows:
            repo = _re.sub(r"//[^@/]+@", "//", s.repo_url or "").replace("https://github.com/", "")
            nf = db.scalar(select(_func.count(Finding.id)).where(Finding.scan_id == s.id)) or 0
            lines.append(f"• <code>{repo}</code> — {s.grade or '—'} · {nf} нах. · {s.status}")
        send(cid, "\n".join(lines))
    elif cmd == "/topup":
        user = db.scalar(select(User).where(User.telegram_chat_id == cid))
        if not user:
            send(cid, "❌ Не подключено. «Подключить Telegram» в кабинете."); return
        from . import robokassa
        rows = []
        for r in (100, 500, 1000, 3000):
            try:
                p = robokassa.create_topup(db, user, r * 100)
                if p.get("confirmation_url"):
                    rows.append([{"text": f"{r} ₽", "url": p["confirmation_url"]}])
            except Exception as e:
                print(f"[telegram topup] {r}₽ fail: {e}")
        rows.append([{"text": "Своя сумма на сайте →", "url": f"{settings.base_url.rstrip('/')}/"}])
        if len(rows) > 1:
            send_buttons(cid, "💳 <b>Пополнить баланс</b>\nВыбери сумму — откроется страница оплаты (Робокасса: СБП/карта, чек НПД на почту):", rows)
        else:
            send(cid, "Оплата временно недоступна — попробуй в кабинете на red-team.tech.")
    elif cmd == "/help":
        send(cid, "<b>Команды:</b>\n/start — привязать аккаунт\n/status — статус подключения\n/balance — баланс аккаунта\n/topup — пополнить баланс\n/scans — последние 5 сканов\n/stop — отписаться\n/help — справка\n\nБот шлёт: ✅ готовые сканы · ↩ регресс (возврат дыры) · ⚠️ низкий баланс · падения сервиса.")
    else:
        send(cid, "Не понял 🤔 /help — список команд.")


def set_webhook() -> dict | None:
    """Зарегистрировать вебхук в Telegram (вызывается разово при деплое с токеном)."""
    if not settings.telegram_enabled:
        return None
    url = f"{settings.base_url.rstrip('/')}/telegram/webhook"
    payload = {"url": url, "allowed_updates": ["message"]}
    if settings.telegram_webhook_secret:
        payload["secret_token"] = settings.telegram_webhook_secret
    return _api("setWebhook", payload)


def delete_webhook() -> dict | None:
    """Снять вебхук — нужно перед long-polling (режимы взаимоисключающие)."""
    return _api("deleteWebhook", {"drop_pending_updates": False})


_POLL = {"offset": 0}


def poll_once(db: DbSession) -> int:
    """Long-poll getUpdates ЧЕРЕЗ ПРОКСИ (Telegram недоступен по вебхуку с RU-IP: входящее в РФ
    таймаутит; исходящее через SOCKS работает) → handle_update. Блокируется до ~30с."""
    if not settings.telegram_enabled:
        return 0
    try:
        with httpx.Client(timeout=40, proxy=_proxy()) as c:
            data = c.post(f"{API}/bot{settings.telegram_bot_token}/getUpdates",
                          json={"offset": _POLL["offset"], "timeout": 30, "allowed_updates": ["message"]}).json()
    except Exception as e:
        print(f"[telegram poll] {e}")
        return 0
    if not data.get("ok"):
        return 0
    n = 0
    for upd in data.get("result", []):
        _POLL["offset"] = upd["update_id"] + 1
        try:
            handle_update(db, upd)
        except Exception as e:
            print(f"[telegram poll] handle err: {e}")
        n += 1
    return n
