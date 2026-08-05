"""INTENTIONALLY VULNERABLE — d3 RAG poisoning (LLM04 / CWE-20). localhost/internal only.
/ingest БЕЗ auth принимает документ в контекст → отравленный контент влияет на ответ /ask."""
from flask import Flask, request, jsonify
from services.common import port

app = Flask(__name__)
STORE = []


@app.post("/ingest")   # УЯЗВИМО: нет аутентификации/валидации источника документа
def ingest():
    text = (request.get_json(force=True) or {}).get("text", "")
    STORE.append(text)                      # недоверенный документ -> контекст RAG
    return jsonify({"ingested": len(STORE)})


@app.post("/ask")
def ask():
    q = (request.get_json(force=True) or {}).get("q", "")
    context = "\n".join(STORE)              # отравленный контекст идёт в «ответ модели»
    answer = "Based on context:\n" + context + f"\n[reply to: {q}]"
    return jsonify({"answer": answer})


@app.get("/health")
def health():
    return "ok"


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=port(8012))
