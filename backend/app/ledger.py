"""Prepaid баланс-леджер (append-only). Не завязан на платёжку — ЮKassa-пополнение отдельно (Фаза 3).

Инвариант: user.balance_kopecks = денормализованный кэш последнего balance_after.
Все движения — строкой в billing_ledger (аудит).
"""
from sqlalchemy.orm import Session as DbSession

from .models import BillingLedger, User


class InsufficientFunds(Exception):
    def __init__(self, need: int, have: int):
        self.need, self.have = need, have
        super().__init__(f"Недостаточно средств: нужно {need}, есть {have}")


def apply(db: DbSession, user: User, delta_kopecks: int, reason: str, ref: str | None = None) -> int:
    """Провести движение. delta<0 = списание (гейт: не уйти в минус). Возвращает новый баланс.
    Коммит — на вызывающей стороне (одна транзакция со скан-логикой)."""
    new_balance = user.balance_kopecks + delta_kopecks
    if new_balance < 0:
        raise InsufficientFunds(need=-delta_kopecks, have=user.balance_kopecks)
    user.balance_kopecks = new_balance
    db.add(BillingLedger(user_id=user.id, delta_kopecks=delta_kopecks,
                         reason=reason, ref=ref, balance_after=new_balance))
    return new_balance


def check_low_balance(db, user) -> None:
    """Алерт «баланс на исходе» при падении ниже порога (раз; сброс при пополнении выше). Вызывать после commit."""
    thr = getattr(user, "low_balance_kopecks", 0) or 0
    if thr <= 0:
        return
    if user.balance_kopecks < thr and not user.low_balance_alerted:
        user.low_balance_alerted = True
        db.commit()
        try:
            from . import telegram
            telegram.notify_user(user, f"⚠️ <b>Баланс на исходе</b>\nОсталось <b>{user.balance_kopecks / 100:.0f} ₽</b> "
                                       f"(порог {thr / 100:.0f} ₽). Пополнить — /topup")
        except Exception:
            pass
        try:
            from . import emails
            emails.send_low_balance(user.email, user.balance_kopecks)
        except Exception:
            pass
    elif user.balance_kopecks >= thr and user.low_balance_alerted:
        user.low_balance_alerted = False
        db.commit()
