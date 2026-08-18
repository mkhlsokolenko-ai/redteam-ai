"""Внутренние machine-to-machine эндпоинты (гейт по общему секрету, НЕ пользовательские).

/internal/harvest-seed — durable-сток меток маховика Аргус/Мутант. GPU-воркер (serve_scan._harvest_seed)
шлёт сюда каждую confirmed-находку из живого скана; хранится в БД app-tier (переживает падёж бокса).
Гейт: заголовок X-Sink-Secret == settings.harvest_sink_secret (пустой секрет → 403, fail-closed)."""
import hashlib
import json
import re

from fastapi import APIRouter, Depends, Header, HTTPException, Response
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from .config import settings
from .db import get_db
from .models import HarvestSeed

router = APIRouter(prefix="/internal", tags=["internal"])


def _gate(x_sink_secret: str | None) -> None:
    if not settings.harvest_sink_secret or x_sink_secret != settings.harvest_sink_secret:
        raise HTTPException(status_code=403, detail="forbidden")


class SeedIn(BaseModel):
    code: str = Field(min_length=1, max_length=8000)
    cls: str = Field(min_length=1, max_length=64)
    repo: str | None = Field(default=None, max_length=512)
    path: str | None = Field(default=None, max_length=512)
    line: int | None = None
    src: str = Field(default="prod-scan", max_length=32)


@router.post("/harvest-seed")
def harvest_seed(body: SeedIn, db: DbSession = Depends(get_db),
                 x_sink_secret: str | None = Header(default=None)):
    """Принять метку маховика. Дедуп по sha256(code). Идемпотентно (повтор → already)."""
    _gate(x_sink_secret)
    code = body.code[:8000]
    h = hashlib.sha256(code.encode("utf-8")).hexdigest()
    if db.scalar(select(HarvestSeed.id).where(HarvestSeed.code_hash == h)):
        total = db.scalar(select(func.count(HarvestSeed.id))) or 0
        return {"ok": True, "status": "duplicate", "total": total}
    repo = re.sub(r"//[^@/\s]+@", "//", body.repo or "")            # срезать github-токен, на всякий
    db.add(HarvestSeed(code_hash=h, cls=body.cls, code=code, repo=repo or None,
                       path=body.path, line=body.line, src=body.src))
    db.commit()
    total = db.scalar(select(func.count(HarvestSeed.id))) or 0
    return {"ok": True, "status": "added", "total": total}


@router.get("/harvest-seed/count")
def harvest_seed_count(db: DbSession = Depends(get_db),
                       x_sink_secret: str | None = Header(default=None)):
    """Сколько меток накоплено (для мониторинга порога дообучения). Тот же гейт."""
    _gate(x_sink_secret)
    total = db.scalar(select(func.count(HarvestSeed.id))) or 0
    by_cls = dict(db.execute(select(HarvestSeed.cls, func.count(HarvestSeed.id))
                             .group_by(HarvestSeed.cls)).all())
    return {"total": total, "by_class": by_cls}


@router.get("/harvest-seed/export")
def harvest_seed_export(db: DbSession = Depends(get_db),
                        x_sink_secret: str | None = Header(default=None),
                        cls: str | None = None, since_id: int = 0, limit: int = 100000):
    """Выгрузка durable-меток как JSONL (ndjson) для дообучения на трейн-боксе.
    Формат строки идентичен входу argus_cycle (`data/argus/confirmed_seeds.jsonl`):
    {"code","cls","repo","path","line","id"}. Фильтры: ?cls= (класс), ?since_id= (инкремент)."""
    _gate(x_sink_secret)
    q = select(HarvestSeed).where(HarvestSeed.id > since_id)
    if cls:
        q = q.where(HarvestSeed.cls == cls)
    rows = db.execute(q.order_by(HarvestSeed.id).limit(limit)).scalars().all()
    body = "\n".join(json.dumps({"id": r.id, "code": r.code, "cls": r.cls,
                                 "repo": r.repo, "path": r.path, "line": r.line},
                                ensure_ascii=False) for r in rows)
    return Response(content=body, media_type="application/x-ndjson")
