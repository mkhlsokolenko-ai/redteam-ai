"""RedTeam backend — точка входа FastAPI.

Фаза 0: каркас + модель данных + healthcheck. Роутеры auth/billing/scans — след. циклы.
Запуск (dev): cd backend && uvicorn app.main:app --reload --port 8080
"""
import logging
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .config import settings
from .db import init_db
from . import auth, billing, robokassa, scans, domains, github, gitlab, yandex, google, repos, stats, admin, support, support_chat, github_app, telegram_routes, metrics, internal

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("redteam")


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()  # dev: создать таблицы. Прод: alembic.
    yield


app = FastAPI(title="RedTeam API", version="0.0.1", lifespan=lifespan)


@app.exception_handler(Exception)
async def unhandled_exception(request: Request, exc: Exception):
    """Ловим НЕобработанные ошибки: пишем трассировку в лог с trace_id, юзеру — понятное
    сообщение + этот код (по нему находим в логах). HTTPException обрабатывается отдельно."""
    tid = uuid.uuid4().hex[:8]
    logger.exception("[%s] %s %s -> %s: %s", tid, request.method, request.url.path,
                     type(exc).__name__, exc)
    return JSONResponse(status_code=500, content={
        "detail": "Внутренняя ошибка сервиса. Мы уже записали её в лог — попробуйте ещё раз через минуту.",
        "trace_id": tid,
    })


app.include_router(auth.router)
app.include_router(billing.router)
app.include_router(robokassa.router)
app.include_router(scans.router)
app.include_router(domains.router)
app.include_router(github.router)
app.include_router(gitlab.router)
app.include_router(yandex.router)
app.include_router(google.router)
app.include_router(repos.router)
app.include_router(stats.router)
app.include_router(admin.router)
app.include_router(admin.gate)
app.include_router(admin.public)
app.include_router(support.router)
app.include_router(support_chat.router)
app.include_router(internal.router)
app.include_router(github_app.router)
app.include_router(telegram_routes.router)
app.include_router(metrics.router)


@app.get("/health")
def health():
    return {"status": "ok", "env": settings.env, "service": "redteam-api"}
