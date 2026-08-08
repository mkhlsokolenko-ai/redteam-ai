"""Клиент GPU-воркера (прод-инференс каскада).

Фаза 0: если GPU_WORKER_URL пуст — МОК (детерминированные находки для разработки/тестов).
Фаза 2: реальный вызов /executor воркера через приватный SSH-туннель (localhost-only).
"""
import hashlib

from .config import settings

# 17 классов таксономии (сокращённо для мока)
_MOCK_CLASSES = [
    ("b2_idor", "high", "◉ высокая"),
    ("d2_ssrf", "high", "◉ высокая"),
    ("a3_secret_leak", "crit", "✓ подтверждено"),
    ("d3_rag_poison", "med", "⊘ требует проверки"),
]


def _seed(repo_url: str) -> int:
    return int(hashlib.sha256(repo_url.encode()).hexdigest(), 16)


def estimate_loc(repo_url: str) -> int:
    """Пред-скан оценка объёма (design S1). Мок: детерминированный по URL.
    Фаза 2: реальный shallow-clone + cloc/tokei в воркере."""
    return _seed(repo_url) % 48000 + 2000       # 2k..50k LOC


def run_scan(repo_url: str, tier: str, loc: int) -> dict:
    """Запустить каскад. Возвращает {grade, findings:[...]}."""
    if settings.gpu_worker_url:
        return _run_real(repo_url, tier, loc)
    return _run_mock(repo_url, tier, loc)


def _run_mock(repo_url: str, tier: str, loc: int) -> dict:
    """Детерминированный мок: 1-4 находки в зависимости от URL."""
    s = _seed(repo_url)
    n = s % 4 + 1
    findings = []
    for i in range(n):
        cls, sev, conf = _MOCK_CLASSES[(s >> (i * 3)) % len(_MOCK_CLASSES)]
        findings.append({
            "cls": cls, "severity": sev, "confidence": conf,
            "file": f"src/module_{i}.py", "line": (s >> i) % 400 + 1,
            "attack_chain": f"[MOCK] источник→{cls}→sink (tier={tier})",
            "sink": "eval()/exec()/fetch()", "taint_path": "req.body → ... → sink",
            "paywalled": True,
        })
    grade = ["A", "B", "C", "D", "F"][min(n, 4)]
    return {"grade": grade, "findings": findings}


def _run_real(repo_url: str, tier: str, loc: int) -> dict:
    """Фаза 2: вызвать GPU-воркер (Semgrep∪CodeQL∪Гончая → Экзекьютер → co-gate)."""
    raise NotImplementedError("GPU-воркер подключается в Фазе 2")
