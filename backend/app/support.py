"""Форма «Написать в поддержку» → письмо на support_email (через UniOne), reply-to на автора."""
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, EmailStr, Field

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
