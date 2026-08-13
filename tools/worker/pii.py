#!/usr/bin/env python3
"""ПДн-детектор 152-ФЗ на GPU-боксе (regex+валидатор, без Natasha) — для аддона `pdn`.
Портирован из backend/app/pdn.py. scan_repo(dir) → находки ПДн (значения МАСКИРУЮТСЯ)."""
import os, re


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
    chk = sum(ds[i] * (9 - i) for i in range(9)) % 101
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


# Границы (?<![A-Za-z0-9]) / (?![A-Za-z0-9]) — чтобы НЕ матчить внутри API-ключей/хешей/токенов (FP).
_B, _E = r"(?<![A-Za-z0-9])", r"(?![A-Za-z0-9])"
_RECOGNIZERS = [
    ("phone_ru", re.compile(_B + r"(?:\+7|8)[\s\-]?\(?\d{3}\)?[\s\-]?\d{3}[\s\-]?\d{2}[\s\-]?\d{2}" + _E), None),
    ("card", re.compile(_B + r"(?:\d[ -]?){13,19}" + _E), _luhn),
    ("snils", re.compile(_B + r"\d{3}[\s-]\d{3}[\s-]\d{3}[\s-]\d{2}" + _E), _snils),
    ("inn", re.compile(_B + r"\d{10}(?:\d{2})?" + _E), _inn),
    # паспорт: серия(4) пробел номер(6) — требуем разделитель (снижает FP на случайных 10-значных)
    ("passport_ru", re.compile(_B + r"\d{4}\s\d{6}" + _E), None),
]

_PII_EXT = (".csv", ".tsv", ".json", ".jsonl", ".txt", ".sql", ".py", ".js", ".ts", ".tsx", ".jsx",
            ".env", ".yaml", ".yml", ".md", ".log", ".xml", ".html")
_SKIP_DIR = ("/node_modules/", "/.git/", "/dist/", "/build/", "/vendor/", "/__pycache__/")


def _mask(kind: str, val: str) -> str:
    digits = re.sub(r"\D", "", val)
    return "***" if len(digits) <= 4 else "*" * (len(digits) - 4) + digits[-4:]


def scan_text(text: str):
    out, taken = [], []
    for kind, rx, validator in _RECOGNIZERS:
        for m in rx.finditer(text or ""):
            span = (m.start(), m.end())
            if any(span[0] < e and s < span[1] for s, e in taken):
                continue
            val = m.group()
            if validator and not validator(val):
                continue
            taken.append(span)
            out.append({"type": kind, "masked": _mask(kind, val)})
    return out


_TYPE_RU = {"snils": "СНИЛС", "inn": "ИНН", "card": "банковская карта", "phone_ru": "телефон +7",
            "passport_ru": "паспорт РФ"}


def scan_repo(repo_dir: str, max_findings: int = 60, per_file: int = 4):
    """Найти ПДн (152-ФЗ) в текстовых файлах репо. Значения МАСКИРУЮТСЯ. Возвращает finding-dict'ы."""
    out = []
    for root, dirs, files in os.walk(repo_dir):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "dist", "build", "vendor", "__pycache__")]
        for fn in files:
            if not fn.lower().endswith(_PII_EXT):
                continue
            fp = os.path.join(root, fn)
            rel = os.path.relpath(fp, repo_dir)
            fl = "/" + rel.replace("\\", "/")
            if any(d in fl for d in _SKIP_DIR):
                continue
            try:
                if os.path.getsize(fp) > 3_000_000:
                    continue
                with open(fp, encoding="utf-8", errors="ignore") as f:
                    lines = f.readlines()
            except Exception:
                continue
            fcount = 0
            for i, line in enumerate(lines, 1):
                for h in scan_text(line):
                    out.append({"cls": "pdn_" + h["type"], "file": rel, "line": i, "gate": "pdn",
                                "type": h["type"], "masked": h["masked"],
                                "title": f"ПДн ({_TYPE_RU.get(h['type'], h['type'])}) в открытом виде",
                                "attack_chain": f"Персональные данные ({_TYPE_RU.get(h['type'], h['type'])}) "
                                                f"хранятся незамаскированными: {rel}:{i} → [{h['type'].upper()}:{h['masked']}]. "
                                                f"Нарушение 152-ФЗ (обезличивание)."})
                    fcount += 1
                    if fcount >= per_file:
                        break
                if fcount >= per_file or len(out) >= max_findings:
                    break
            if len(out) >= max_findings:
                return out
    return out
