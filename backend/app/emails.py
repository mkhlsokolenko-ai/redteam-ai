"""Письма red-team.tech: брендовые HTML-шаблоны + отправка.

Транспорт (по приоритету): UniOne HTTP-API (порт 443 — обходит блок SMTP у Timeweb) →
SMTP (если задан) → лог в консоль (dev/пока не настроено).
Шаблоны: magic-link (вход/регистрация), пополнение баланса, предупреждение о низком балансе.
"""
import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

import httpx

from .config import settings

_BG, _CARD, _ACCENT, _TEXT, _MUTED, _BORDER = "#08090A", "#0F1011", "#EF1735", "#FFFFFF", "#8A8F98", "#23252A"


def _wrap(title: str, body: str, cta_text: str = "", cta_url: str = "") -> str:
    cta = (f'<a href="{cta_url}" style="display:inline-block;background:{_ACCENT};color:#fff;text-decoration:none;'
           f'padding:12px 24px;border-radius:8px;font-weight:600;font-size:15px;margin:8px 0">{cta_text}</a>') if cta_text else ""
    return f"""<!DOCTYPE html><html><body style="margin:0;background:{_BG};font-family:-apple-system,Segoe UI,Roboto,sans-serif;color:#D0D6E0">
<div style="max-width:480px;margin:0 auto;padding:32px 20px">
  <div style="font-family:'Courier New',monospace;font-weight:600;font-size:18px;color:{_ACCENT};margin-bottom:24px">red-team<span style="color:#EDE5E7">.tech</span></div>
  <div style="background:{_CARD};border:1px solid {_BORDER};border-radius:14px;padding:28px">
    <h1 style="color:{_TEXT};font-size:20px;margin:0 0 14px">{title}</h1>
    <div style="font-size:15px;line-height:1.6;color:#D0D6E0">{body}</div>
    {cta}
  </div>
  <div style="color:#62666D;font-size:12px;line-height:1.6;margin-top:20px">
    red-team.tech — сканер уязвимостей AI-кода · Самозанятый Соколенко М.В., ИНН 772374232935<br>
    Если это письмо пришло по ошибке — просто проигнорируй его.
  </div>
</div></body></html>"""


def send(to: str, subject: str, html: str, reply_to: str | None = None) -> None:
    """Отправить письмо: UniOne HTTP-API → SMTP → лог."""
    if settings.unione_api_key:
        _send_unione(to, subject, html, reply_to)
    elif settings.smtp_host:
        _send_smtp(to, subject, html)
    else:
        print(f"[email → {to}] {subject}\n{html[:300]}...")


def _send_unione(to: str, subject: str, html: str, reply_to: str | None = None) -> None:
    """Транзакционное письмо через UniOne (Unisender). HTTP по 443."""
    msg = {
        "recipients": [{"email": to}],
        "subject": subject,
        "from_email": settings.mail_from,
        "from_name": settings.unione_from_name,
        "body": {"html": html},
        "track_links": 0, "track_read": 0,
    }
    if reply_to:
        msg["reply_to"] = reply_to
    payload = {"message": msg}
    url = settings.unione_api_url.rstrip("/") + "/en/transactional/api/v1/email/send.json"
    headers = {"X-API-KEY": settings.unione_api_key, "Content-Type": "application/json"}
    # us1 геоблокирует RU-IP → при заданном unione_proxy идём через SOCKS сквозь не-RU бокс
    with httpx.Client(timeout=20, proxy=settings.unione_proxy or None) as c:
        r = c.post(url, json=payload, headers=headers)
    r.raise_for_status()
    data = r.json()
    if data.get("status") != "success":
        raise RuntimeError(f"UniOne error: {data}")


def _send_smtp(to: str, subject: str, html: str) -> None:
    msg = MIMEMultipart("alternative")
    msg["Subject"], msg["From"], msg["To"] = subject, settings.mail_from, to
    msg.attach(MIMEText(html, "html", "utf-8"))
    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=20) as s:
        s.ehlo()
        if s.has_extn("starttls"):                 # STARTTLS только если сервер его предлагает
            s.starttls(); s.ehlo()
        if settings.smtp_user:
            s.login(settings.smtp_user, settings.smtp_pass)
        s.sendmail(settings.mail_from, [to], msg.as_string())


# ── Шаблоны ──────────────────────────────────────────────────────────────

def send_magic_link(email: str, link: str) -> None:
    html = _wrap("Вход в red-team.tech",
                 "Нажми кнопку ниже, чтобы войти. Ссылка действует 15 минут и работает один раз.",
                 "Войти", link)
    send(email, "Ссылка для входа · red-team.tech", html)


def send_topup_success(email: str, amount_kopecks: int, balance_kopecks: int) -> None:
    html = _wrap("Баланс пополнен",
                 f"На счёт зачислено <b style='color:#fff'>{amount_kopecks/100:.0f} ₽</b>.<br>"
                 f"Текущий баланс: <b style='color:#fff'>{balance_kopecks/100:.0f} ₽</b>.<br>"
                 f"Чек НПД придёт отдельным письмом от ЮKassa.",
                 "В кабинет", f"{settings.base_url}/")
    send(email, "Баланс пополнен · red-team.tech", html)


def send_admin_otp(email: str, code: str) -> None:
    html = _wrap("Код входа в админ-панель",
                 f"Одноразовый код для входа в админ-панель red-team.tech:<br><br>"
                 f"<b style='color:#fff;font-size:28px;letter-spacing:4px;font-family:monospace'>{code}</b><br><br>"
                 f"Действует 10 минут, один раз. Если это не ты — просто проигнорируй письмо и смени доступы.")
    send(email, "Код входа в админку · red-team.tech", html)


def send_support(user_email: str, name: str, message: str) -> None:
    """Письмо из формы поддержки → на support_email, с reply-to на автора (отвечаешь прямо из ящика)."""
    import html as _h
    body = (f"<b>От:</b> {_h.escape(name or '—')} &lt;{_h.escape(user_email)}&gt;<br><br>"
            f"<div style='white-space:pre-line'>{_h.escape(message)}</div>")
    send(settings.support_email, f"Поддержка red-team.tech — от {user_email}",
         _wrap("Обращение в поддержку", body), reply_to=user_email)


def send_low_balance(email: str, balance_kopecks: int) -> None:
    html = _wrap("Баланс на исходе",
                 f"На счёте осталось <b style='color:#fff'>{balance_kopecks/100:.0f} ₽</b>. "
                 f"Пополни, чтобы сканы не прерывались (минимум тщательного скана — 150 ₽).",
                 "Пополнить", f"{settings.base_url}/")
    send(email, "Низкий баланс · red-team.tech", html)
