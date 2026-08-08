"""Биллинг. Фаза 0: только чтение баланса + dev-пополнение (для тестов).

ЮKassa-пополнение (`/topup` + `/webhook`) — ФАЗА 3 (в конце): требует живой домен +
страницу с данными самозанятого/ИП для регистрации мерчанта. До тех пор баланс
пополняется вручную (dev-эндпоинт / админ-начисление), внутренний леджер уже работает.
"""
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session as DbSession

from . import ledger
from .auth import current_user
from .config import settings
from .db import get_db
from .models import User

router = APIRouter(prefix="/billing", tags=["billing"])


@router.get("/balance")
def balance(user: User = Depends(current_user)):
    return {"balance_kopecks": user.balance_kopecks}


class CreditRequest(BaseModel):
    amount_kopecks: int = Field(gt=0, le=10_000_00)   # ≤10000₽ за раз (dev-предохранитель)


@router.post("/dev/credit")
def dev_credit(body: CreditRequest, db: DbSession = Depends(get_db),
               user: User = Depends(current_user)):
    """DEV-ONLY ручное пополнение (пока нет ЮKassa). В проде — 404."""
    if settings.is_prod:
        raise HTTPException(status_code=404)
    new_balance = ledger.apply(db, user, body.amount_kopecks, reason="topup", ref="dev")
    db.commit()
    return {"ok": True, "balance_kopecks": new_balance}


# TODO Фаза 3 (домен + страница самозанятого готовы):
#   POST /billing/topup   → создать платёж ЮKassa → redirect на оплату
#   POST /billing/webhook → payment.succeeded → ledger.apply(+amount, reason="topup", ref=payment_id)
