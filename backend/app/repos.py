"""Подключение репозиториев + функций на них (design «Дополнительные функции · включаются на репо»).

Помесячные функции списываются с баланса при включении (recurring-списание — бэклог, next_charge_at).
Событийные (autopr/brand/human) — флаг, списание по факту события (бэклог).
"""
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from . import ledger
from .auth import current_user
from .db import get_db
from .models import Repo, RepoAddon, User, utcnow

router = APIRouter(prefix="/repos", tags=["repos"])

# каталог функций (цена в копейках); period: mo (помесячно за репо) | event (за событие)
ADDONS = {
    "pdn":     {"name": "Карта ПДн и обезличка · 152-ФЗ", "price": 30000, "period": "mo", "icon": "🛡",
                "note": "Находит и маскирует персональные данные (СНИЛС/ИНН/паспорт/карты + имена и адреса) в коде и данных."},
    "gate":    {"name": "Блокирующий гейт в PR",           "price": 15000, "period": "mo", "icon": "🚦",
                "requires": "github_app",
                "note": "Красный статус блокирует мёрж PR с критичными находками. Требует установки GitHub App «red-team.tech» на репозиторий (права Checks + Pull requests)."},
    "regress": {"name": "Регресс-сторож",                  "price": 9000,  "period": "mo", "icon": "↩",
                "note": "Помнит закрытые находки и поднимает тревогу, если та же уязвимость вернулась после рефакторинга."},
    "secrets": {"name": "Секрет-вахта",                    "price": 12000, "period": "mo", "icon": "🔑",
                "note": "Ищет ключи и секреты в коде и во всей истории git, подсказывает порядок ротации."},
    "autopr":  {"name": "Авто-PR с фиксом",                "price": 4000,  "period": "event", "icon": "🔧",
                "requires": "github_app",
                "note": "Сканер сам открывает pull request с патчем и тестом. Требует GitHub App «red-team.tech» (права Contents + Pull requests)."},
    "brand":   {"name": "Отчёт под клиента",               "price": 20000, "period": "event", "icon": "📄",
                "note": "PDF с вашим логотипом, подписью и датой — отдать заказчику. Секреты замаскированы."},
}


@router.get("/addons")
def addon_catalog():
    return [{"id": k, **v} for k, v in ADDONS.items()]


class ConnectRepo(BaseModel):
    full_name: str


@router.post("/connect")
def connect_repo(body: ConnectRepo, db: DbSession = Depends(get_db), user: User = Depends(current_user)):
    fn = body.full_name.strip()
    if "/" not in fn:
        raise HTTPException(status_code=422, detail="Ожидается owner/repo")
    exists = db.scalar(select(Repo).where(Repo.user_id == user.id, Repo.full_name == fn))
    if exists:
        return _repo_dict(exists)
    r = Repo(user_id=user.id, full_name=fn)
    db.add(r); db.commit(); db.refresh(r)
    return _repo_dict(r)


@router.get("/connected")
def connected(db: DbSession = Depends(get_db), user: User = Depends(current_user)):
    rs = db.scalars(select(Repo).where(Repo.user_id == user.id).order_by(Repo.id.desc())).all()
    return [_repo_dict(r) for r in rs]


@router.post("/{repo_id}/disconnect")
def disconnect(repo_id: int, db: DbSession = Depends(get_db), user: User = Depends(current_user)):
    r = _owned(db, repo_id, user)
    for a in r.addons:
        db.delete(a)
    db.delete(r); db.commit()
    return {"ok": True}


class AddonToggle(BaseModel):
    enable: bool


@router.post("/{repo_id}/addons/{addon_id}")
def toggle_addon(repo_id: int, addon_id: str, body: AddonToggle,
                 db: DbSession = Depends(get_db), user: User = Depends(current_user)):
    if addon_id not in ADDONS:
        raise HTTPException(status_code=404, detail="Неизвестная функция")
    r = _owned(db, repo_id, user)
    meta = ADDONS[addon_id]
    ra = db.scalar(select(RepoAddon).where(RepoAddon.repo_id == r.id, RepoAddon.addon_id == addon_id))
    if body.enable:
        if ra and ra.active:
            return {"ok": True, "already": True}
        # помесячные — списываем за первый месяц при включении
        if meta["period"] == "mo":
            try:
                ledger.apply(db, user, -meta["price"], reason="addon", ref=f"{r.id}:{addon_id}")
            except ledger.InsufficientFunds as e:
                db.rollback()
                raise HTTPException(status_code=402, detail={
                    "error": "insufficient_funds", "cost_kopecks": meta["price"],
                    "topup_needed_kopecks": e.need - e.have})
        if ra is None:
            ra = RepoAddon(repo_id=r.id, addon_id=addon_id)
            db.add(ra)
        ra.active = True
        ra.enabled_at = utcnow()
        ra.next_charge_at = utcnow() + timedelta(days=30) if meta["period"] == "mo" else None
        db.commit()
        return {"ok": True, "charged_kopecks": meta["price"] if meta["period"] == "mo" else 0,
                "balance_kopecks": user.balance_kopecks}
    else:
        if ra:
            ra.active = False
            db.commit()               # pro-rata возврат помесячных — бэклог
        return {"ok": True}


class MonitorConfig(BaseModel):
    enabled: bool
    channel: str = "email"       # email | telegram | webhook
    contact: str | None = None
    trigger: str = "pr"          # pr | push | schedule


@router.post("/{repo_id}/monitoring")
def set_monitoring(repo_id: int, body: MonitorConfig,
                   db: DbSession = Depends(get_db), user: User = Depends(current_user)):
    """Настроить мониторинг репо: когда сканировать (триггер) и куда уведомлять (канал+контакт)."""
    if body.channel not in ("email", "telegram", "webhook"):
        raise HTTPException(status_code=422, detail="channel: email | telegram | webhook")
    if body.trigger not in ("pr", "push", "schedule"):
        raise HTTPException(status_code=422, detail="trigger: pr | push | schedule")
    if body.enabled and not (body.contact and body.contact.strip()):
        raise HTTPException(status_code=422, detail="Укажите контакт для уведомлений")
    r = _owned(db, repo_id, user)
    r.monitoring = body.enabled
    r.notify_channel = body.channel
    r.notify_contact = (body.contact or "").strip() or None
    r.scan_trigger = body.trigger
    db.commit()
    return _repo_dict(r)


def _owned(db: DbSession, repo_id: int, user: User) -> Repo:
    r = db.get(Repo, repo_id)
    if r is None or r.user_id != user.id:
        raise HTTPException(status_code=404, detail="Репозиторий не найден")
    return r


def _repo_dict(r: Repo) -> dict:
    return {"id": r.id, "full_name": r.full_name, "monitoring": r.monitoring,
            "notify_channel": r.notify_channel, "notify_contact": r.notify_contact,
            "scan_trigger": r.scan_trigger,
            "addons": [a.addon_id for a in r.addons if a.active]}
