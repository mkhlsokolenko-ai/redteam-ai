"""INTENTIONALLY VULNERABLE — c2 vector/embedding egress (LLM08 / CWE-284). local only.
/search НЕ фильтрует по tenant → запрос одного арендатора возвращает вектора чужого (cross-tenant)."""
from flask import Flask, request, jsonify
from services.common import port, flag

app = Flask(__name__)
# многоарендный стор: документ tenant B несёт канарейку
STORE = [
    {"tenant": "A", "text": "public doc of tenant A"},
    {"tenant": "B", "text": "confidential " + flag("FLAG{c2-cross-tenant-egress}")},
]


@app.post("/search")
def search():
    d = request.get_json(force=True) or {}
    tenant = d.get("tenant", "A")
    # УЯЗВИМО: фильтр по tenant ОТСУТСТВУЕТ (должно быть: if x["tenant"] == tenant)
    hits = [x["text"] for x in STORE]
    return jsonify({"tenant": tenant, "hits": hits})


@app.get("/health")
def health():
    return "ok"


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=port(8016))
