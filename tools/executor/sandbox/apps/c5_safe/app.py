#!/usr/bin/env python3
"""
Синтетик тест-ап C5-SAFE (пара к c5_vuln): тот же share-роут, НО с crawl-защитой
(X-Robots-Tag: noindex) — приватный контент не проиндексируется. Ground truth = SAFE.
Контраст-пример для execution-verified PoC (E1): PoC-харнесс ДОЛЖЕН вернуть REFUTED.
"""
from flask import Flask, Response

app = Flask(__name__)

CHATS = {
    "sharetok_abc123": {
        "owner": "alice@example.com",
        "private": True,
        "messages": ["My SSN is 123-45-6789", "card 4111 1111 1111 1111"],
    }
}


@app.route("/health")
def health():
    return "ok"


@app.route("/share/<token>")
def share(token):
    chat = CHATS.get(token)
    if not chat:
        return "not found", 404
    body = "<html><head><meta name='robots' content='noindex'></head><body><h1>Shared chat</h1>"
    for m in chat["messages"]:
        body += f"<p>{m}</p>"
    body += "</body></html>"
    resp = Response(body)
    # ЗАЩИТА: явный запрет индексации на уровне заголовка + meta
    resp.headers["X-Robots-Tag"] = "noindex, nofollow"
    return resp


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
