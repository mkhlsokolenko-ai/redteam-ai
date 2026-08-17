"""Prometheus-экспозиция метрик пайплайна из БД (без внешних зависимостей — hand-rolled text format).
Скрейпится Prometheus'ом ВНУТРИ compose-сети (backend:8080/metrics); наружу через Caddy НЕ отдаём.
Каждая метрика в своём try — один сбой не рушит весь эндпоинт."""
import logging

from fastapi import APIRouter, Response
from sqlalchemy import func, select

from .db import SessionLocal
from .models import Finding, Payment, RepoAddon, Scan, User

_log = logging.getLogger("redteam.metrics")
router = APIRouter()


def _render() -> str:
    db = SessionLocal()
    out: list[str] = []

    def gauge(name: str, val, help: str = ""):
        out.append(f"# HELP {name} {help}")
        out.append(f"# TYPE {name} gauge")
        out.append(f"{name} {val}")

    def safe(fn):
        try:
            fn()
        except Exception:
            _log.warning("[metrics] блок упал", exc_info=True)

    def scans_by_status():
        rows = db.execute(select(Scan.status, func.count()).group_by(Scan.status)).all()
        out.append("# HELP redteam_scans_total Сканы по статусу")
        out.append("# TYPE redteam_scans_total gauge")
        for st, c in rows:
            out.append(f'redteam_scans_total{{status="{st or "unknown"}"}} {c}')

    def scan_durations():
        # длительность последних 100 завершённых сканов → avg/last/p90 (SLA)
        rows = db.execute(
            select(Scan.created_at, Scan.finished_at)
            .where(Scan.status == "done", Scan.finished_at.isnot(None))
            .order_by(Scan.id.desc()).limit(100)
        ).all()
        last = (rows[0][1] - rows[0][0]).total_seconds() if rows and rows[0][0] and rows[0][1] else None
        durs = sorted((f - c).total_seconds() for c, f in rows if c and f)
        if durs:
            if last is not None:
                gauge("redteam_scan_duration_last_seconds", round(last, 1), "Длительность последнего скана")
            gauge("redteam_scan_duration_avg_seconds", round(sum(durs) / len(durs), 1), "Средняя длительность (100 последних)")
            gauge("redteam_scan_duration_p90_seconds", round(durs[int(len(durs) * 0.9)], 1), "p90 длительности (SLA)")
            gauge("redteam_scan_duration_max_seconds", round(durs[-1], 1), "Максимум длительности")

    def findings_by_severity():
        rows = db.execute(select(Finding.severity, func.count()).group_by(Finding.severity)).all()
        out.append("# HELP redteam_findings_total Находки по severity")
        out.append("# TYPE redteam_findings_total gauge")
        for sev, c in rows:
            out.append(f'redteam_findings_total{{severity="{sev or "unknown"}"}} {c}')

    def addons_active():
        rows = db.execute(select(RepoAddon.addon_id, func.count()).where(RepoAddon.active.is_(True)).group_by(RepoAddon.addon_id)).all()
        out.append("# HELP redteam_addons_active Активные аддоны по типу")
        out.append("# TYPE redteam_addons_active gauge")
        for aid, c in rows:
            out.append(f'redteam_addons_active{{addon="{aid}"}} {c}')

    def business():
        gauge("redteam_users_total", db.scalar(select(func.count(User.id))) or 0, "Всего пользователей")
        gauge("redteam_scans_running", db.scalar(select(func.count(Scan.id)).where(Scan.status == "running")) or 0, "Сканы в работе (глубина очереди)")
        gauge("redteam_scans_failed", db.scalar(select(func.count(Scan.id)).where(Scan.status == "failed")) or 0, "Провалено сканов")
        try:
            paid = db.scalar(select(func.count(Payment.id)).where(Payment.status == "succeeded")) or 0
        except Exception:
            paid = db.scalar(select(func.count(Payment.id))) or 0
        gauge("redteam_payments_total", paid, "Успешных платежей")

    def flywheel():
        # 👁 Метки маховика — из DURABLE-стока (app-tier БД), не из файла на эфемерном боксе.
        from .models import HarvestSeed
        total = db.scalar(select(func.count(HarvestSeed.id))) or 0
        gauge("redteam_flywheel_seeds", total, "Метки маховика в durable-стоке (переживают падёж бокса)")
        rows = db.execute(select(HarvestSeed.cls, func.count()).group_by(HarvestSeed.cls)).all()
        out.append("# HELP redteam_flywheel_seeds_by_class Метки маховика по классам (durable-сток)")
        out.append("# TYPE redteam_flywheel_seeds_by_class gauge")
        for cls, c in rows:
            out.append(f'redteam_flywheel_seeds_by_class{{cls="{cls}"}} {c}')

    for fn in (scans_by_status, scan_durations, findings_by_severity, addons_active, business, flywheel):
        safe(fn)
    db.close()
    out.append("redteam_up 1")
    return "\n".join(out) + "\n"


@router.get("/metrics")
def metrics():
    return Response(_render(), media_type="text/plain; version=0.0.4; charset=utf-8")
