"""Пополнение баланса через Robokassa (СБП/карты) + авточек НПД («Робочеки СМЗ» → «Мой налог»).

Флоу:
  POST /billing/robokassa/topup {amount_kopecks} → создаём Payment(pending), InvId = Payment.id →
    строим подписанный URL Robokassa (+ Receipt для авточека СМЗ) → фронт редиректит на оплату →
  Robokassa зовёт ResultURL (POST /billing/robokassa/result) → проверяем подпись Password2 →
    зачисляем в леджер идемпотентно → отвечаем "OK{InvId}" (иначе Robokassa ретраит).
  SuccessURL/FailURL — редиректы обратно на сайт (баланс уже зачислен в result).

Подпись:
  запрос:  md5(login:OutSum:InvId[:Receipt]:Password1)      (Receipt — URL-encoded JSON, если фискализация)
  result:  md5(OutSum:InvId:Password2)                       (сравнение регистронезависимо)

InvId = Payment.id (автоинкремент) — уникальный integer-номер счёта; обратный маппинг по нему.
yookassa_id хранит generic-ref "rk-<InvId>" (переиспользуем колонку без миграции схемы).
"""
import hashlib
import json
import urllib.parse
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import PlainTextResponse, RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from . import ledger
from .auth import current_user
from .config import settings
from .db import get_db
from .models import Payment, User, utcnow

router = APIRouter(prefix="/billing/robokassa", tags=["billing"])
RK_URL = "https://auth.robokassa.ru/Merchant/Index.aspx"


def _md5(s: str) -> str:
    return hashlib.md5(s.encode("utf-8")).hexdigest()


def _require_config():
    if not (settings.robokassa_merchant_login and settings.robokassa_password1):
        raise HTTPException(status_code=503, detail="Оплата временно недоступна")


def _receipt(rub: str) -> str | None:
    """СЫРОЙ JSON Receipt для «Робочеки СМЗ» (самозанятый, НПД → tax=none). None, если фискализация off.
    ВАЖНО: возвращаем СЫРОЙ JSON — он идёт в ПОДПИСЬ без url-кодирования; url-кодируется ТОЛЬКО при
    вставке в URL (Robokassa декодирует param обратно в сырой JSON и им же проверяет подпись). Иначе — ошибка 29."""
    if not settings.robokassa_fiscalization:
        return None
    receipt = {
        "items": [{
            "name": "Пополнение баланса red-team.tech",
            "quantity": 1,
            "sum": float(rub),
            "payment_method": "full_payment",
            "payment_object": "service",
            "tax": "none",   # НПД (422-ФЗ) — без НДС
        }],
    }
    return json.dumps(receipt, ensure_ascii=False, separators=(",", ":"))


class TopupRequest(BaseModel):
    amount_kopecks: int = Field(ge=10000, le=1_000_000_00)   # мин 100₽


def create_topup(db: DbSession, user: User, amount_kopecks: int) -> dict:
    """Создать счёт Robokassa. Возвращает {confirmation_url, payment_id}. Используется и роутом, и диспетчером billing.topup."""
    _require_config()
    rub = f"{amount_kopecks / 100:.2f}"
    # Payment сначала — чтобы получить InvId (= Payment.id). yookassa_id временно уникален.
    pay = Payment(user_id=user.id, yookassa_id=f"rk-tmp-{uuid.uuid4().hex}",
                  amount_kopecks=amount_kopecks, status="pending")
    db.add(pay)
    db.flush()                        # получить pay.id без коммита
    inv_id = pay.id
    pay.yookassa_id = f"rk-{inv_id}"
    db.commit()

    login = settings.robokassa_merchant_login
    receipt_json = _receipt(rub)                    # СЫРОЙ JSON (или None)
    # Подпись: Receipt (если есть) идёт между InvId и Password1 — СЫРЫМ JSON (без url-encode!), иначе ошибка 29
    if receipt_json:
        sign_src = f"{login}:{rub}:{inv_id}:{receipt_json}:{settings.robokassa_password1}"
    else:
        sign_src = f"{login}:{rub}:{inv_id}:{settings.robokassa_password1}"
    signature = _md5(sign_src)

    desc = urllib.parse.quote(f"Пополнение баланса red-team.tech на {rub} RUB")
    url = (f"{RK_URL}?MerchantLogin={login}&OutSum={rub}&InvId={inv_id}"
           f"&Description={desc}&SignatureValue={signature}&Culture=ru&Encoding=utf-8")
    if receipt_json:
        url += f"&Receipt={urllib.parse.quote(receipt_json)}"   # url-encode ТОЛЬКО в URL
    if settings.robokassa_is_test:
        url += "&IsTest=1"
    return {"confirmation_url": url, "payment_id": inv_id}


REFUND_URL = "https://services.robokassa.ru/PartnerRegisterService/api/Operation/RefundOperation"


def refund_receipt(rub: str) -> list | None:
    """Позиции чека возврата (НПД, tax=none). None, если фискализация off."""
    if not settings.robokassa_fiscalization:
        return None
    return [{
        "name": "Возврат: пополнение баланса red-team.tech",
        "quantity": 1, "sum": float(rub),
        "payment_method": "full_payment", "payment_object": "service", "tax": "none",
    }]


def refund_operation(op_key: str, amount_kopecks: int) -> dict:
    """Инициировать возврат через Partner-API Robokassa (RefundOperation).
    Требует активированного Partner-API (robokassa_partner_id) и включённого флага.
    Возвращает {ok, detail}. НЕ бросает — вызывающий помечает статус."""
    if not (settings.robokassa_refund_api and settings.robokassa_partner_id and op_key):
        return {"ok": False, "detail": "api_disabled"}
    import httpx
    rub = f"{amount_kopecks / 100:.2f}"
    payload = {"RoboxPartnerId": settings.robokassa_partner_id, "OpKey": op_key, "RefundSum": rub}
    rc = refund_receipt(rub)
    if rc:
        payload["Receipt"] = json.dumps({"items": rc}, ensure_ascii=False)
    try:
        r = httpx.post(REFUND_URL, json=payload, timeout=30)
        r.raise_for_status()
        data = r.json()
        if data.get("success") or data.get("resultCode") == 0:
            return {"ok": True, "detail": "refunded"}
        return {"ok": False, "detail": str(data.get("error") or data)}
    except Exception as e:
        return {"ok": False, "detail": f"api_error: {e}"}


@router.post("/topup")
def topup(body: TopupRequest, db: DbSession = Depends(get_db), user: User = Depends(current_user)):
    """Создать счёт Robokassa на пополнение. Возвращает confirmation_url (редирект на оплату)."""
    return create_topup(db, user, body.amount_kopecks)


async def _parse_form_or_query(request: Request) -> dict:
    """Robokassa шлёт данные и form-urlencoded (POST), и query (GET). Собираем оба.
    Тело парсим вручную (urlencoded) — без зависимости python-multipart."""
    data = dict(request.query_params)
    try:
        raw = await request.body()
        if raw:
            for k, v in urllib.parse.parse_qsl(raw.decode("utf-8", "replace")):
                data.setdefault(k, v)
    except Exception:
        pass
    return data


def _credit(db: DbSession, inv_id: int, out_sum: str) -> bool:
    """Зачислить платёж по InvId идемпотентно. True если зачтён/уже зачтён."""
    pay = db.get(Payment, inv_id)
    if pay is None:
        return False
    if pay.status == "succeeded":
        return True                                # уже зачтён (идемпотентность)
    # сверка суммы (защита от подмены OutSum)
    if abs(round(float(out_sum) * 100) - pay.amount_kopecks) > 0:
        return False
    user = db.get(User, pay.user_id)
    ledger.apply(db, user, pay.amount_kopecks, reason="topup", ref=f"rk-{inv_id}")
    pay.status = "succeeded"; pay.captured_at = utcnow()
    db.commit()
    from . import emails
    try: emails.send_topup_success(user.email, pay.amount_kopecks, user.balance_kopecks)
    except Exception: pass
    return True


@router.api_route("/result", methods=["GET", "POST"])
async def result(request: Request, db: DbSession = Depends(get_db)):
    """ResultURL: проверяем подпись Password2, зачисляем, отвечаем OK{InvId}."""
    _require_config()
    data = await _parse_form_or_query(request)
    out_sum = data.get("OutSum") or data.get("outSum") or ""
    inv_raw = data.get("InvId") or data.get("invId") or ""
    signature = (data.get("SignatureValue") or data.get("crc") or "").upper()
    if not (out_sum and inv_raw and signature):
        return PlainTextResponse("bad request", status_code=400)
    expected = _md5(f"{out_sum}:{inv_raw}:{settings.robokassa_password2}").upper()
    if signature != expected:
        return PlainTextResponse("bad sign", status_code=400)
    try:
        inv_id = int(inv_raw)
    except ValueError:
        return PlainTextResponse("bad invid", status_code=400)
    if _credit(db, inv_id, out_sum):
        return PlainTextResponse(f"OK{inv_id}")
    return PlainTextResponse("fail", status_code=400)


@router.api_route("/success", methods=["GET", "POST"])
async def success(request: Request, db: DbSession = Depends(get_db)):
    """SuccessURL: пользователь вернулся после оплаты. Баланс уже зачтён в /result;
    подстрахуемся идемпотентным зачислением и редиректим в кабинет."""
    data = await _parse_form_or_query(request)
    out_sum = data.get("OutSum") or ""
    inv_raw = data.get("InvId") or ""
    # SuccessURL подписывается Password1 — сверяем, если пришла подпись
    sig = (data.get("SignatureValue") or "").upper()
    if out_sum and inv_raw and sig:
        exp = _md5(f"{out_sum}:{inv_raw}:{settings.robokassa_password1}").upper()
        if sig == exp:
            try: _credit(db, int(inv_raw), out_sum)
            except Exception: pass
    return RedirectResponse(url=f"{settings.base_url}/?topup=done", status_code=302)


@router.api_route("/fail", methods=["GET", "POST"])
async def fail():
    """FailURL: оплата не завершена."""
    return RedirectResponse(url=f"{settings.base_url}/?topup=fail", status_code=302)
