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
_BODYTX = "#C9CFD8"


def _button(text: str, url: str) -> str:
    """Bulletproof-кнопка (таблица — чтобы рендерилась в Outlook/Gmail)."""
    if not text:
        return ""
    return (
        f'<table role="presentation" cellpadding="0" cellspacing="0" style="margin:22px 0 4px">'
        f'<tr><td align="center" bgcolor="{_ACCENT}" style="border-radius:10px">'
        f'<a href="{url}" style="display:inline-block;padding:13px 30px;font-family:-apple-system,Segoe UI,Roboto,sans-serif;'
        f'font-size:15px;font-weight:600;color:#ffffff;text-decoration:none;border-radius:10px">{text}</a>'
        f'</td></tr></table>')


def _wrap(title: str, body: str, cta_text: str = "", cta_url: str = "", preheader: str = "") -> str:
    """Брендовый HTML-конверт письма (dark, table-based, email-safe)."""
    pre = (f'<div style="display:none;max-height:0;overflow:hidden;opacity:0">{preheader}</div>' if preheader else "")
    logo = (
        f'<span style="display:inline-block;width:11px;height:11px;border:2px solid {_ACCENT};'
        f'border-radius:50%;vertical-align:middle;margin-right:8px"></span>'
        f'<span style="font-family:\'Courier New\',monospace;font-weight:700;font-size:18px;color:{_TEXT};vertical-align:middle">'
        f'red-team<span style="color:{_ACCENT}">.tech</span></span>')
    return f"""<!DOCTYPE html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark"><title>{title}</title></head>
<body style="margin:0;padding:0;background:{_BG};-webkit-text-size-adjust:100%">{pre}
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:{_BG}">
<tr><td align="center" style="padding:32px 16px">
  <table role="presentation" width="480" cellpadding="0" cellspacing="0" style="max-width:480px;width:100%">
    <tr><td style="padding:0 4px 22px">{logo}</td></tr>
    <tr><td style="background:{_CARD};border:1px solid {_BORDER};border-radius:16px;padding:30px 28px">
      <h1 style="margin:0 0 14px;font-family:-apple-system,Segoe UI,Roboto,sans-serif;font-size:21px;font-weight:600;color:{_TEXT}">{title}</h1>
      <div style="font-family:-apple-system,Segoe UI,Roboto,sans-serif;font-size:15px;line-height:1.65;color:{_BODYTX}">{body}</div>
      {_button(cta_text, cta_url)}
    </td></tr>
    <tr><td style="padding:20px 6px 0;font-family:-apple-system,Segoe UI,Roboto,sans-serif;font-size:12px;line-height:1.7;color:#62666D">
      <b style="color:#7A7F87">red-team.tech</b> — сканер уязвимостей AI-native приложений<br>
      Поддержка: <a href="mailto:support@red-team.tech" style="color:{_ACCENT};text-decoration:none">support@red-team.tech</a><br>
      Самозанятый Соколенко М.В., ИНН 772374232935<br>
      <span style="color:#4A4E55">Если письмо пришло по ошибке — просто проигнорируйте его.</span>
    </td></tr>
  </table>
</td></tr></table></body></html>"""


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
                 "Нажмите кнопку ниже, чтобы войти. Ссылка действует 15 минут и работает один раз.",
                 "Войти", link, preheader="Ваша ссылка для входа (15 минут)")
    send(email, "Ссылка для входа · red-team.tech", html)


def send_topup_success(email: str, amount_kopecks: int, balance_kopecks: int) -> None:
    html = _wrap("Баланс пополнен",
                 f"На счёт зачислено <b style='color:#fff'>{amount_kopecks/100:.0f} ₽</b>.<br>"
                 f"Текущий баланс: <b style='color:#fff'>{balance_kopecks/100:.0f} ₽</b>.<br>"
                 f"Чек НПД («Мой налог») сформирован автоматически и придёт от Robokassa.",
                 "В кабинет", f"{settings.base_url}/",
                 preheader=f"Зачислено {amount_kopecks/100:.0f} ₽, баланс {balance_kopecks/100:.0f} ₽")
    send(email, "Баланс пополнен · red-team.tech", html)


def send_refund(email: str, amount_kopecks: int, kind: str, status: str) -> None:
    """Уведомление о возврате. kind=balance_credit — зачислено на баланс; money_out — возврат на карту/СБП."""
    amt = f"{amount_kopecks/100:.0f} ₽"
    if kind == "balance_credit":
        body = (f"Мы зачислили <b style='color:#fff'>{amt}</b> на ваш баланс red-team.tech. "
                f"Сумму можно сразу использовать для сканирований.")
        cta = ("В кабинет", f"{settings.base_url}/")
    elif status == "done":
        body = (f"Возврат <b style='color:#fff'>{amt}</b> на исходный способ оплаты (карта/СБП) выполнен. "
                f"Зачисление на счёт занимает обычно 1–3 рабочих дня в зависимости от банка. "
                f"Чек возврата НПД сформирован в «Мой налог».")
        cta = ("", "")
    else:
        body = (f"Ваш запрос на возврат <b style='color:#fff'>{amt}</b> принят и обрабатывается. "
                f"Деньги вернутся на исходный способ оплаты в течение 10 рабочих дней (оферта §5).")
        cta = ("", "")
    html = _wrap("Возврат средств", body, cta[0], cta[1], preheader=f"Возврат {amt}")
    send(email, "Возврат средств · red-team.tech", html)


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


def send_enterprise_lead(lead: dict) -> None:
    """Заявка с корпоративной / on-prem страницы → на личный адрес владельца (enterprise_lead_email),
    reply-to на контакт заявителя. Адрес получателя НЕ фигурирует во фронте — только тут, на сервере."""
    import html as _h
    def _f(label, val):
        val = (val or "").strip()
        return f"<tr><td style='padding:4px 12px 4px 0;color:#8A8F98'>{label}</td><td style='color:#fff'>{_h.escape(val) or '—'}</td></tr>" if val or label in ("Сообщение",) else ""
    rows = (_f("Имя", lead.get("name")) + _f("Компания", lead.get("company"))
            + _f("Email", lead.get("email")) + _f("Телефон", lead.get("phone"))
            + _f("Размер команды", lead.get("team")) + _f("Формат", lead.get("deployment")))
    msg = _h.escape((lead.get("message") or "").strip()) or "—"
    body = (f"<table style='border-collapse:collapse;font-size:14px'>{rows}</table>"
            f"<div style='margin-top:14px;color:#8A8F98'>Сообщение:</div>"
            f"<div style='white-space:pre-line;color:#fff;margin-top:4px'>{msg}</div>")
    send(settings.enterprise_lead_email,
         f"On-prem заявка · {(lead.get('company') or lead.get('name') or lead.get('email') or 'без имени')}",
         _wrap("Новая корпоративная заявка", body), reply_to=(lead.get("email") or None))


def send_regress_alert(email: str, repo_url: str, reintroduced: list) -> None:
    """Регресс-сторож: ранее закрытая уязвимость вернулась после рефакторинга."""
    import html as _h
    items = "".join(f"<li><b style='color:#fff'>{_h.escape(r.get('cls',''))}</b> — "
                    f"{_h.escape(r.get('title') or '')} <span style='color:#8A8F98'>({_h.escape(r.get('file') or '')})</span></li>"
                    for r in reintroduced[:20])
    body = (f"В репозитории <b style='color:#fff'>{_h.escape(repo_url)}</b> вернулись ранее закрытые уязвимости "
            f"(регресс после рефакторинга):<ul style='margin:10px 0;padding-left:18px'>{items}</ul>"
            f"Рекомендуем перепроверить фиксы.")
    html = _wrap("Регресс: вернулась уязвимость", body, "Открыть отчёт", f"{settings.base_url}/",
                 preheader=f"Вернулось уязвимостей: {len(reintroduced)}")
    send(email, "⚠ Регресс уязвимости · red-team.tech", html)


def send_low_balance(email: str, balance_kopecks: int) -> None:
    html = _wrap("Баланс на исходе",
                 f"На счёте осталось <b style='color:#fff'>{balance_kopecks/100:.0f} ₽</b>. "
                 f"Пополни, чтобы сканы не прерывались (минимум тщательного скана — 150 ₽).",
                 "Пополнить", f"{settings.base_url}/")
    send(email, "Низкий баланс · red-team.tech", html)
