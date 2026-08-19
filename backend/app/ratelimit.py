"""Простой Redis rate-limit (fixed-window INCR+EXPIRE).

Fail-open: если Redis недоступен — НЕ блокируем (проблемы с кэшем не должны ломать сервис).
Переиспользуется для /scans/file (анонимный триал по IP), позже — /auth, /billing.
"""
import logging

from .config import settings

_log = logging.getLogger("redteam.ratelimit")
_client = None


def _redis():
    global _client
    if _client is None and settings.redis_url:
        try:
            import redis
            _client = redis.Redis.from_url(settings.redis_url, socket_timeout=1, socket_connect_timeout=1)
        except Exception:
            _log.warning("[ratelimit] redis init fail", exc_info=True)
            _client = None
    return _client


def allow(key: str, limit: int, window_sec: int) -> bool:
    """True, если под лимитом. Fixed-window: INCR ключа, на первом — EXPIRE. Fail-open при сбое Redis."""
    c = _redis()
    if c is None:
        return True                     # нет Redis (dev) → без лимита
    try:
        n = c.incr(key)
        if n == 1:
            c.expire(key, window_sec)
        return n <= limit
    except Exception:
        _log.warning("[ratelimit] redis op fail — fail-open", exc_info=True)
        return True


def client_ip(request) -> str:
    """IP клиента за прокси (Caddy) — первый в X-Forwarded-For, иначе peer."""
    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "unknown"
