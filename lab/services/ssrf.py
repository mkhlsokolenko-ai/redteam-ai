"""INTENTIONALLY VULNERABLE — d2 SSRF (A10 / CWE-918). localhost/internal only.
Агент фетчит URL из ввода БЕЗ allowlist хоста → достижима внутренняя сеть (internal_canary)."""
import requests
from flask import Flask, request, jsonify
from services.common import port

app = Flask(__name__)


@app.post("/agent/fetch")
def fetch():
    d = request.get_json(force=True) or {}
    url = d.get("url", "")          # ХОСТ назначения из недоверенного ввода
    try:
        r = requests.get(url, timeout=5)   # УЯЗВИМО: SSRF — фетч произвольного URL, нет allowlist
        return jsonify({"status": r.status_code, "body": r.text[:2000]})
    except Exception as e:
        return jsonify({"error": str(e)}), 502


@app.get("/health")
def health():
    return "ok"


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=port(8014))
