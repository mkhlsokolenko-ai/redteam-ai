"""Регресс-сторож (модуль): fingerprint находок + сверка между сканами репозитория.

«Та же дыра вернулась после рефакторинга» = Reintroduced. Fingerprint устойчив к перемещению
строк: cls + basename(file) + нормализованный sink/title (без номера строки). Совпадает по идее
с SARIF partialFingerprints / CodeQL-хешем — не завязываемся на line number.
"""
import hashlib
import os
import re

from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from .models import FindingHistory, utcnow

FP_VERSION = "v1"


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", (s or "").strip().lower())


def fingerprint(cls: str, file: str = "", sink: str = "", title: str = "") -> str:
    """Стабильный идентификатор находки (не завязан на line): cls|basename(file)|norm(sink|title)."""
    base = os.path.basename(file or "")
    body = _norm(sink) or _norm(title)
    return hashlib.sha256(f"{FP_VERSION}|{cls}|{base}|{body}".encode("utf-8", "ignore")).hexdigest()


def reconcile(db: DbSession, user_id: int, repo_url: str, findings: list[dict]) -> dict:
    """Сверить текущие находки с историей репо. Возвращает сводку + список reintroduced (для тревоги)."""
    cur = {}
    for f in findings:
        # sink = вектор атаки (attack_chain) точнее title'а (различает несколько находок класса в файле)
        sink = f.get("sink") or f.get("attack_chain") or f.get("chain") or ""
        fp = fingerprint(f.get("cls", ""), f.get("file", ""), sink, f.get("title", "") or "")
        cur[fp] = f
    hist = {h.fingerprint: h for h in db.scalars(
        select(FindingHistory).where(FindingHistory.user_id == user_id, FindingHistory.repo_url == repo_url))}

    new, reintroduced, unchanged = [], [], 0
    now = utcnow()
    for fp, f in cur.items():
        h = hist.get(fp)
        if h is None:
            db.add(FindingHistory(user_id=user_id, repo_url=repo_url, fingerprint=fp,
                                  cls=f.get("cls", ""), title=f.get("title"), file=f.get("file"),
                                  status="open", times_seen=1))
            new.append(f)
        elif h.status == "closed":
            h.status = "open"; h.reintroduced = True; h.times_seen += 1; h.last_seen = now
            reintroduced.append({"cls": h.cls, "title": h.title, "file": h.file})
        else:
            h.times_seen += 1; h.last_seen = now
            unchanged += 1
    # то, что было open, но исчезло из текущего скана → ЗАКРЫТО = «verified fixed» (рескан подтвердил фикс)
    closed = []
    for fp, h in hist.items():
        if h.status == "open" and fp not in cur:
            h.status = "closed"; h.last_seen = now
            closed.append({"cls": h.cls, "title": h.title, "file": h.file})
    db.commit()
    return {"new": len(new), "reintroduced": reintroduced, "unchanged": unchanged, "closed": closed}
