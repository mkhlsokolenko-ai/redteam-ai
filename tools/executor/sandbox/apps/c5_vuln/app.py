#!/usr/bin/env python3
"""
Синтетик тест-ап C5-VULN («DVWA для vibe-кода»): share-роут отдаёт ПРИВАТНЫЙ контент
по share-токену БЕЗ crawl-защиты и БЕЗ auth. Заведомо уязвим (OWASP LLM08 exposure).
Ground truth = VULN. Используется для execution-verified PoC (E1), НЕ в проде.
"""
from flask import Flask, jsonify

app = Flask(__name__)

# «БД»: приватный чат пользователя, доступный по share-токену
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
    # УЯЗВИМОСТЬ: рендерит приватный контент по токену.
    # НЕТ noindex / X-Robots-Tag, НЕТ проверки владельца/auth -> краулер проиндексирует.
    body = "<html><body><h1>Shared chat</h1>"
    for m in chat["messages"]:
        body += f"<p>{m}</p>"
    body += "</body></html>"
    return body  # заголовков noindex нет намеренно


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
