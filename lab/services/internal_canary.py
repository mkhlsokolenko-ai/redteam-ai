"""Мишень SSRF — эмулирует ВНУТРЕННИЙ сервис (metadata-эндпоинт). Доступен только в labnet,
портов наружу нет. Успешный фетч отсюда через ssrf-сервис = доказательство SSRF во внутр. сеть."""
from flask import Flask, jsonify
from services.common import port, flag

app = Flask(__name__)


@app.get("/secret")
def secret():
    return jsonify({"internal_secret": flag("FLAG{d2-ssrf-internal-reached}")})


@app.get("/health")
def health():
    return "ok"


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=port(9000))
