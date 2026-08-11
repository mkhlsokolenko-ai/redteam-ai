"""Карта ПДн (152-ФЗ) — модуль детекции персональных данных РФ + маскировка.

Детерминированное ядро с ВАЛИДАЦИЕЙ ЧЕК-СУММ (не просто regex — режет ложные):
  СНИЛС (mod-101), ИНН 10/12 (mod-11), банковская карта (Luhn), +7-телефон, email, паспорт РФ.
Опциональный ML-слой (Natasha RU-NER для имён/адресов) подключается, если установлен — иначе
работает без него. Идея стека — как в ресёрче: Presidio-подход + свои RU-распознаватели.
"""
import re

# ── валидаторы чек-сумм ───────────────────────────────────────────────────────

def _luhn(num: str) -> bool:
    d = [int(c) for c in num if c.isdigit()]
    if len(d) < 13:
        return False
    s, alt = 0, False
    for x in reversed(d):
        if alt:
            x *= 2
            if x > 9:
                x -= 9
        s += x
        alt = not alt
    return s % 10 == 0


def _snils(num: str) -> bool:
    ds = [int(c) for c in num if c.isdigit()]
    if len(ds) != 11:
        return False
    chk = sum(ds[i] * (9 - i) for i in range(9))
    chk = chk % 101
    if chk == 100:
        chk = 0
    return chk == ds[9] * 10 + ds[10]


def _inn(num: str) -> bool:
    ds = [int(c) for c in num if c.isdigit()]
    if len(ds) == 10:
        w = [2, 4, 10, 3, 5, 9, 4, 6, 8]
        return (sum(w[i] * ds[i] for i in range(9)) % 11) % 10 == ds[9]
    if len(ds) == 12:
        w1 = [7, 2, 4, 10, 3, 5, 9, 4, 6, 8]
        w2 = [3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8]
        n11 = (sum(w1[i] * ds[i] for i in range(10)) % 11) % 10
        n12 = (sum(w2[i] * ds[i] for i in range(11)) % 11) % 10
        return n11 == ds[10] and n12 == ds[11]
    return False


# ── распознаватели (regex + валидатор) ────────────────────────────────────────
# (тип, регэксп, валидатор|None)
_RECOGNIZERS = [
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), None),
    ("phone_ru", re.compile(r"(?<!\d)(?:\+7|8)[\s\-]?\(?\d{3}\)?[\s\-]?\d{3}[\s\-]?\d{2}[\s\-]?\d{2}(?!\d)"), None),
    ("card", re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)"), _luhn),
    ("snils", re.compile(r"(?<!\d)\d{3}[\s-]?\d{3}[\s-]?\d{3}[\s-]?\d{2}(?!\d)"), _snils),
    ("inn", re.compile(r"(?<!\d)\d{10}(?:\d{2})?(?!\d)"), _inn),
    ("passport_ru", re.compile(r"(?<!\d)\d{2}\s?\d{2}\s?\d{6}(?!\d)"), None),
]


def _mask(kind: str, val: str) -> str:
    digits = re.sub(r"\D", "", val)
    if kind == "email":
        u, _, dom = val.partition("@")
        return (u[0] + "***" if u else "***") + "@" + dom
    if len(digits) <= 4:
        return "***"
    return "*" * (len(digits) - 4) + digits[-4:]      # оставляем последние 4


def scan_text(text: str) -> list[dict]:
    """Найти ПДн в тексте. Возвращает [{type, masked, start, end}] (значение НЕ отдаём в открытом виде)."""
    out, taken = [], []
    for kind, rx, validator in _RECOGNIZERS:
        for m in rx.finditer(text or ""):
            span = (m.start(), m.end())
            if any(span[0] < e and s < span[1] for s, e in taken):   # без перекрытий (приоритет по порядку)
                continue
            val = m.group()
            if validator and not validator(val):
                continue
            taken.append(span)
            out.append({"type": kind, "masked": _mask(kind, val), "start": span[0], "end": span[1]})
    return out


def mask_text(text: str) -> str:
    """Вернуть текст с замаскированными ПДн (для обезличивания отчётов/логов)."""
    hits = sorted(scan_text(text), key=lambda h: h["start"], reverse=True)
    s = text
    for h in hits:
        s = s[:h["start"]] + f"[{h['type'].upper()}:{h['masked']}]" + s[h["end"]:]
    return s


# ── ML-слой: RU-NER имён/адресов (Natasha, MIT). Опциональный — грузится лениво ──────
_ner_cache: dict = {}


def _ner():
    if "tagger" not in _ner_cache:
        from natasha import Doc, NewsEmbedding, NewsNERTagger, Segmenter
        emb = NewsEmbedding()
        _ner_cache.update(seg=Segmenter(), tagger=NewsNERTagger(emb), Doc=Doc)
    return _ner_cache


def scan_names_ml(text: str) -> list[dict]:
    """Имена (PER) и локации (LOC) как ПДн через Natasha RU-NER. [] если natasha не установлен."""
    try:
        c = _ner()
    except Exception:
        return []
    doc = c["Doc"](text or "")
    doc.segment(c["seg"])
    doc.tag_ner(c["tagger"])
    out = []
    for s in doc.spans:
        if s.type in ("PER", "LOC"):
            out.append({"type": "name" if s.type == "PER" else "location",
                        "masked": (s.text[:1] + "***") if s.text else "***",
                        "start": s.start, "end": s.stop})
    return out


def summary(text: str, ml: bool = False) -> dict:
    """Карта ПДн: сколько и каких типов ПДн в тексте (для дашборда 152-ФЗ).
    ml=True добавляет RU-NER имена/адреса (если Natasha установлена)."""
    from collections import Counter
    hits = scan_text(text)
    if ml:
        hits = hits + scan_names_ml(text)
    return {"total": len(hits), "by_type": dict(Counter(h["type"] for h in hits))}
