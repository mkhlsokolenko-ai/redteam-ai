"""arq-воркер: durable-очередь сканов (переживает рестарт backend; сериализация max_jobs=1 под один GPU-бокс).
Запуск (отдельный контейнер): arq app.worker.WorkerSettings. Требует REDIS_URL.
Backend кладёт задачу через enqueue_job('run_scan_task', ...); тут она исполняется _run_scan_job'ом."""
import asyncio
import logging

from arq import cron
from arq.connections import RedisSettings

from .config import settings

_log = logging.getLogger("redteam.worker")


async def run_scan_task(ctx, scan_id: int, repo_url: str, tier: str, loc: int, github_token: str | None):
    """arq-задача: гоняет синхронный _run_scan_job в threadpool (не блокируя event-loop воркера)."""
    from .scans import _run_scan_job
    _log.info("[arq] scan %s старт (%s, %s)", scan_id, repo_url, tier)
    await asyncio.get_event_loop().run_in_executor(None, _run_scan_job, scan_id, repo_url, tier, loc, github_token)
    _log.info("[arq] scan %s готово", scan_id)


def _cleanup_stuck_scans():
    """Зависшие 'running' сканы (прерваны рестартом) → 'failed', чтобы не висели вечно."""
    try:
        from sqlalchemy import select
        from .db import SessionLocal
        from .models import Scan, utcnow
        db = SessionLocal()
        stuck = db.scalars(select(Scan).where(Scan.status == "running")).all()
        for s in stuck:
            s.status = "failed"
            s.error = "Скан прерван перезапуском сервиса — запустите заново."
            s.finished_at = utcnow()
        if stuck:
            db.commit()
        db.close()
        _log.info("[arq] очищено зависших сканов: %d", len(stuck))
    except Exception:
        _log.warning("[arq] cleanup stuck scans FAIL", exc_info=True)


async def run_blackbox_task(ctx, scan_id: int):
    """arq-задача: 👁 Аргус/EASM-скан внешней поверхности (в threadpool — не блокирует event-loop)."""
    from .domains import _run_blackbox_job
    _log.info("[arq] blackbox %s старт", scan_id)
    await asyncio.get_event_loop().run_in_executor(None, _run_blackbox_job, scan_id)
    _log.info("[arq] blackbox %s готово", scan_id)


async def charge_addons_task(ctx):
    """Крон: помесячное списание за активные аддоны (period=mo) с наступившим next_charge_at."""
    from .repos import charge_due_addons
    res = await asyncio.get_event_loop().run_in_executor(None, charge_due_addons)
    _log.info("[arq] recurring-addons: %s", res)


async def _telegram_poll_loop():
    """Long-poll Telegram через прокси (вебхук не работает с RU-IP). Один поллер = scan-worker (single-proc)."""
    from . import telegram
    from .config import settings
    from .db import SessionLocal
    telegram.delete_webhook()                          # снять вебхук перед getUpdates
    _log.info("[telegram] long-polling запущен (bot=%s)", settings.telegram_bot_username)
    loop = asyncio.get_event_loop()
    while True:
        try:
            db = SessionLocal()
            await loop.run_in_executor(None, telegram.poll_once, db)
            db.close()
        except Exception as e:
            _log.warning("[telegram] poll loop err: %s", e)
            await asyncio.sleep(3)


async def _startup(ctx):
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    _cleanup_stuck_scans()
    try:
        from .config import settings
        if settings.telegram_enabled:
            asyncio.create_task(_telegram_poll_loop())
    except Exception:
        _log.warning("[telegram] poll start FAIL", exc_info=True)
    _log.info("[arq] воркер поднят (max_jobs=1)")


class WorkerSettings:
    functions = [run_scan_task, run_blackbox_task]
    cron_jobs = [cron(charge_addons_task, hour=3, minute=17)]   # раз в сутки 03:17 — помесячный ре-чардж аддонов
    on_startup = _startup
    max_jobs = 1                                   # один скан за раз (один GPU-бокс, single-thread серв)
    job_timeout = 1800                             # 30 мин на скан (крупные репо + CodeQL)
    keep_result = 300
    redis_settings = RedisSettings.from_dsn(settings.redis_url or "redis://redis:6379/0")
