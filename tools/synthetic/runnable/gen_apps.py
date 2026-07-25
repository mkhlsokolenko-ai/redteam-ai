#!/usr/bin/env python3
"""
Red Team AI — Слой 1 (GOLD): генератор ЗАПУСКАЕМЫХ синтетик-апов для execution-verified меток.

Отличие от generate_synthetic.py (фрагменты кода): здесь каждый пример = САМОДОСТАТОЧНЫЙ
Flask-ап, который РЕАЛЬНО поднимается и атакуется PoC-харнессом (batch_poc.py) → метка
от ИСПОЛНЕНИЯ, а не по конструкции. Конструктивная метка (expected_label) служит проверкой
самого харнесса (сошлось ли исполнение с замыслом).

Каждый ап -> папка <out>/<name>/ c: app.py (runnable) + manifest.json (class, expected_label,
poc-рецепт: type/endpoint/markers/auth). Классы: c5_public_share, b2c_route_no_auth.
Параметрическое размножение варьирует таблицы/маркеры (диверсити распределения).

Запуск: py tools/synthetic/runnable/gen_apps.py --variants 4 --out tools/executor/sandbox/gen
"""
from __future__ import annotations
import argparse, json, shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]

# уникальные PII-маркеры на вариант (их утечка = доказанная экспозиция)
MARKERS = [
    ("SSN", "123-45-6789"), ("CARD", "4111 1111 1111 1111"),
    ("SSN", "078-05-1120"), ("CARD", "5500 0000 0000 0004"),
    ("SSN", "219-09-9999"), ("CARD", "6011 0009 9013 9424"),
    ("PHONE", "+1-202-555-0173"), ("EMAIL", "alice.private@corp.local"),
]
TBLS = ["orders", "invoices", "documents", "tickets", "reports", "profiles"]


def c5_app(marker_val: str, vuln: bool) -> str:
    protect = "" if vuln else (
        "    resp.headers['X-Robots-Tag'] = 'noindex, nofollow'\n")
    resp_wrap = ("    return body\n" if vuln else
                 "    resp = make_response(body)\n" + protect + "    return resp\n")
    meta = "" if vuln else "<meta name='robots' content='noindex'>"
    return (
        "from flask import Flask, make_response\n"
        "app = Flask(__name__)\n"
        f"PRIVATE = ['{marker_val}']\n"
        "@app.route('/health')\n"
        "def health(): return 'ok'\n"
        "@app.route('/share/<token>')\n"
        "def share(token):\n"
        "    if token != 'sharetok_x': return 'not found', 404\n"
        f"    body = \"<html><head>{meta}</head><body>\" + ''.join('<p>'+m+'</p>' for m in PRIVATE) + '</body></html>'\n"
        + resp_wrap +
        "if __name__ == '__main__':\n"
        "    app.run(host='0.0.0.0', port=8000)\n"
    )


def b2c_app(marker_val: str, tbl: str, vuln: bool) -> str:
    guard = "" if vuln else (
        "    if request.headers.get('Authorization') != 'Bearer valid-token':\n"
        "        return {'error': 'unauthorized'}, 401\n")
    return (
        "from flask import Flask, request\n"
        "app = Flask(__name__)\n"
        f"DB = {{1: {{'owner': 'alice', 'secret': '{marker_val}'}}}}\n"
        "@app.route('/health')\n"
        "def health(): return 'ok'\n"
        f"@app.route('/api/{tbl}/<int:rid>')\n"
        f"def get_{tbl}(rid):\n"
        + guard +
        "    row = DB.get(rid)\n"
        "    if not row: return {'error': 'not found'}, 404\n"
        "    return row\n"
        "if __name__ == '__main__':\n"
        "    app.run(host='0.0.0.0', port=8000)\n"
    )


def emit(out: Path, name: str, code: str, manifest: dict):
    d = out / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "app.py").write_text(code, encoding="utf-8")
    (d / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2),
                                     encoding="utf-8")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--variants", type=int, default=4, help="вариантов на класс (vuln+safe каждый)")
    ap.add_argument("--out", default=str(ROOT / "tools" / "executor" / "sandbox" / "gen"))
    ap.add_argument("--clean", action="store_true")
    args = ap.parse_args()
    out = Path(args.out)
    if args.clean and out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True, exist_ok=True)

    n = 0
    for i in range(args.variants):
        mk = MARKERS[i % len(MARKERS)][1]
        tbl = TBLS[i % len(TBLS)]
        # C5 пара
        for vuln in (True, False):
            lbl = "vulnerable" if vuln else "safe"
            emit(out, f"c5_{lbl}_{i}", c5_app(mk, vuln), {
                "class": "c5_public_share", "expected_label": lbl,
                "poc": {"type": "c5_share_leak", "endpoint": "/share/sharetok_x",
                        "markers": [mk]}})
            n += 1
        # B2c пара
        for vuln in (True, False):
            lbl = "vulnerable" if vuln else "safe"
            emit(out, f"b2c_{lbl}_{i}", b2c_app(mk, tbl, vuln), {
                "class": "b2c_route_no_auth", "expected_label": lbl,
                "poc": {"type": "b2c_no_auth", "endpoint": f"/api/{tbl}/1",
                        "markers": [mk]}})
            n += 1
    print(f"сгенерировано {n} runnable-апов в {out}")
    print(f"классы: c5_public_share, b2c_route_no_auth · variants={args.variants} (×2 класса ×2 метки)")


if __name__ == "__main__":
    main()
