"""Биллинг: prepaid-баланс + пополнение через ЮKassa (СБП/карта/Т-Pay) с чеком НПД (самозанятый).

Флоу пополнения:
  POST /billing/topup {amount_kopecks} → создаём платёж в ЮKassa (с receipt для чека НПД) →
  возвращаем confirmation_url → фронт редиректит на оплату →
  ЮKassa шлёт вебхук payment.succeeded → сервер ПЕРЕПРОВЕРЯЕТ статус по API → зачисляем в леджер (идемпотентно).
Чек НПД: receipt в платеже + привязка «Мой налог» к ЮKassa → автофискализация в ФНС.
"""
import uuid

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from . import ledger
from .auth import current_user
from .config import settings
from .db import get_db
from .models import Payment, User, utcnow

router = APIRouter(prefix="/billing", tags=["billing"])
YK_API = "https://api.yookassa.ru/v3"


@router.get("/balance")
def balance(user: User = Depends(current_user)):
    return {"balance_kopecks": user.balance_kopecks,
            "low_balance_kopecks": getattr(user, "low_balance_kopecks", 0) or 0}


class LowBalanceRequest(BaseModel):
    threshold_kopecks: int = Field(ge=0, le=100000000)


@router.post("/low-balance")
def set_low_balance(body: LowBalanceRequest, db: DbSession = Depends(get_db), user: User = Depends(current_user)):
    """Порог алерта «баланс на исходе» (0=выкл). Придёт в Telegram + на почту при падении ниже."""
    user.low_balance_kopecks = int(body.threshold_kopecks)
    user.low_balance_alerted = False
    db.commit()
    return {"ok": True, "low_balance_kopecks": user.low_balance_kopecks}


@router.get("/history")
def history(db: DbSession = Depends(get_db), user: User = Depends(current_user)):
    """История операций баланса (пополнения/списания) для кабинета."""
    from .models import BillingLedger
    rows = db.scalars(select(BillingLedger).where(BillingLedger.user_id == user.id)
                      .order_by(BillingLedger.id.desc()).limit(50)).all()
    _reason = {"topup": "Пополнение", "scan": "Скан", "addon": "Функция", "refund": "Возврат", "adjust": "Коррекция"}
    return [{"delta_kopecks": r.delta_kopecks, "reason": r.reason,
             "reason_ru": _reason.get(r.reason, r.reason), "ref": r.ref,
             "balance_after_kopecks": r.balance_after, "created_at": r.created_at.isoformat()} for r in rows]


class CreditRequest(BaseModel):
    amount_kopecks: int = Field(gt=0, le=10_000_00)


@router.post("/dev/credit")
def dev_credit(body: CreditRequest, db: DbSession = Depends(get_db), user: User = Depends(current_user)):
    """DEV-ONLY ручное пополнение. В проде — 404."""
    if settings.is_prod:
        raise HTTPException(status_code=404)
    nb = ledger.apply(db, user, body.amount_kopecks, reason="topup", ref="dev")
    db.commit()
    return {"ok": True, "balance_kopecks": nb}


# ── ЮKassa ─────────────────────────────────────────────────────────────────

def _yk_auth():
    if not (settings.yookassa_shop_id and settings.yookassa_secret_key):
        raise HTTPException(status_code=503, detail="Оплата временно недоступна")
    return (settings.yookassa_shop_id, settings.yookassa_secret_key)


class TopupRequest(BaseModel):
    amount_kopecks: int = Field(ge=10000, le=1_000_000_00)   # мин 100₽


@router.post("/topup")
def topup(body: TopupRequest, db: DbSession = Depends(get_db), user: User = Depends(current_user)):
    """Создать платёж на пополнение баланса. Диспетчер: Robokassa (если настроена) иначе ЮKassa.
    Возвращает confirmation_url — фронт редиректит на оплату."""
    if settings.payment_provider == "robokassa":
        from . import robokassa
        return robokassa.create_topup(db, user, body.amount_kopecks)
    # ── ЮKassa (переходный период, до отключения) ──
    rub = f"{body.amount_kopecks / 100:.2f}"
    payload = {
        "amount": {"value": rub, "currency": "RUB"},
        "capture": True,
        "confirmation": {"type": "redirect", "return_url": f"{settings.base_url}/?topup=done"},
        "description": f"Пополнение баланса red-team.tech на {rub} ₽",
        "metadata": {"user_id": str(user.id)},
    }
    # receipt — только если ЮKassa настроена на фискализацию (привязан «Мой налог»); иначе чеки вручную
    if settings.yookassa_fiscalization:
        payload["receipt"] = {
            "customer": {"email": user.email},
            "items": [{
                "description": "Пополнение баланса red-team.tech",
                "quantity": "1.00",
                "amount": {"value": rub, "currency": "RUB"},
                "vat_code": 1, "payment_subject": "service", "payment_mode": "full_prepayment",
            }],
        }
    try:
        r = httpx.post(f"{YK_API}/payments", json=payload, auth=_yk_auth(),
                       headers={"Idempotence-Key": uuid.uuid4().hex}, timeout=20)
        r.raise_for_status()
    except httpx.HTTPError as e:
        raise HTTPException(status_code=502, detail=f"ЮKassa: {e}")
    p = r.json()
    db.add(Payment(user_id=user.id, yookassa_id=p["id"], amount_kopecks=body.amount_kopecks, status="pending"))
    db.commit()
    return {"confirmation_url": p["confirmation"]["confirmation_url"], "payment_id": p["id"]}


@router.post("/webhook")
async def webhook(request: Request, db: DbSession = Depends(get_db)):
    """Уведомление ЮKassa. НЕ доверяем телу — перепроверяем статус по API, зачисляем идемпотентно."""
    body = await request.json()
    obj = (body or {}).get("object", {})
    pid = obj.get("id")
    if not pid:
        return {"ok": True}
    pay = db.scalar(select(Payment).where(Payment.yookassa_id == pid))
    if pay is None or pay.status == "succeeded":
        return {"ok": True}                                   # неизвестный или уже зачтён (идемпотентность)
    # серверная перепроверка статуса
    try:
        r = httpx.get(f"{YK_API}/payments/{pid}", auth=_yk_auth(), timeout=20)
        r.raise_for_status()
        status = r.json().get("status")
    except httpx.HTTPError:
        return {"ok": False}
    if status == "succeeded":
        user = db.get(User, pay.user_id)
        ledger.apply(db, user, pay.amount_kopecks, reason="topup", ref=pid)
        pay.status = "succeeded"; pay.captured_at = utcnow()
        db.commit()
        from . import emails
        try: emails.send_topup_success(user.email, pay.amount_kopecks, user.balance_kopecks)
        except Exception: pass
    elif status == "canceled":
        pay.status = "canceled"; db.commit()
    return {"ok": True}
