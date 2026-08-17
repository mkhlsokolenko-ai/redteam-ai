"""Формы обратной связи → письма (через UniOne), reply-to на автора:
  • /support           — поддержка → support_email
  • /enterprise/lead   — корпоративная / on-prem заявка → личный адрес владельца (не светится во фронте)."""
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy.orm import Session as DbSession

from .db import get_db

router = APIRouter(tags=["support"])


class SupportMsg(BaseModel):
    email: EmailStr
    name: str | None = Field(default=None, max_length=120)
    message: str = Field(min_length=5, max_length=5000)


@router.post("/support")
def support(body: SupportMsg):
    from . import emails
    try:
        emails.send_support(body.email, (body.name or "").strip(), body.message.strip())
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Не удалось отправить: {e}")
    return {"ok": True, "message": "Спасибо! Мы ответим на указанную почту."}


class EnterpriseLead(BaseModel):
    email: EmailStr
    name: str | None = Field(default=None, max_length=120)
    company: str | None = Field(default=None, max_length=160)
    phone: str | None = Field(default=None, max_length=40)
    team: str | None = Field(default=None, max_length=60)          # размер команды/парка
    deployment: str | None = Field(default=None, max_length=60)    # on-prem / air-gapped / private-cloud
    message: str | None = Field(default=None, max_length=5000)


@router.post("/enterprise/lead")
def enterprise_lead(body: EnterpriseLead, db: DbSession = Depends(get_db)):
    """Заявка с корпстраницы. Получатель (личная почта) задан только на сервере — во фронт не отдаётся.
    Лид СНАЧАЛА сохраняется в БД (не теряется при падении почты), уведомление — best-effort."""
    from . import emails
    from .models import EnterpriseLead as LeadRow
    data = body.model_dump()
    row = LeadRow(name=data.get("name"), company=data.get("company"), email=data["email"],
                  phone=data.get("phone"), team=data.get("team"),
                  deployment=data.get("deployment"), message=data.get("message"))
    db.add(row)
    db.commit()                                   # лид зафиксирован независимо от почты
    try:
        emails.send_enterprise_lead(data)
        row.emailed = True
        db.commit()
    except Exception as e:
        print(f"[enterprise lead] письмо не ушло (лид #{row.id} сохранён в БД): {e}")
    return {"ok": True, "message": "Заявка отправлена. Свяжемся с вами в течение рабочего дня."}
