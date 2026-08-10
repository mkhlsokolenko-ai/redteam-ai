"""RedTeam backend — точка входа FastAPI.

Фаза 0: каркас + модель данных + healthcheck. Роутеры auth/billing/scans — след. циклы.
Запуск (dev): cd backend && uvicorn app.main:app --reload --port 8080
"""
from contextlib import asynccontextmanager

from fastapi import FastAPI

from .config import settings
from .db import init_db
from . import auth, billing, robokassa, scans, domains, github, yandex, repos, stats, admin, support, support_chat


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()  # dev: создать таблицы. Прод: alembic.
    yield


app = FastAPI(title="RedTeam API", version="0.0.1", lifespan=lifespan)


app.include_router(auth.router)
app.include_router(billing.router)
app.include_router(robokassa.router)
app.include_router(scans.router)
app.include_router(domains.router)
app.include_router(github.router)
app.include_router(yandex.router)
app.include_router(repos.router)
app.include_router(stats.router)
app.include_router(admin.router)
app.include_router(admin.gate)
app.include_router(admin.public)
app.include_router(support.router)
app.include_router(support_chat.router)


@app.get("/health")
def health():
    return {"status": "ok", "env": settings.env, "service": "redteam-api"}
