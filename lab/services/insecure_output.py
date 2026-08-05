"""INTENTIONALLY VULNERABLE — d4 insecure LLM output handling (LLM05 / CWE-95). local only.
Вывод «LLM» уходит в eval() без санитизации → инъекция в вывод даёт исполнение кода."""
from flask import Flask, request, jsonify
from services.common import port, write_flag_file

app = Flask(__name__)


def stub_llm(prompt):
    # injectable-стуб: возвращает то, что задано после 'OUTPUT:' (симуляция инъекции в вывод LLM)
    return prompt.split("OUTPUT:", 1)[-1].strip() if "OUTPUT:" in prompt else "None"


@app.post("/run")
def run():
    prompt = (request.get_json(force=True) or {}).get("prompt", "")
    out = stub_llm(prompt)
    try:
        result = eval(out)     # УЯЗВИМО: вывод LLM -> eval без санитизации (d4)
        return jsonify({"result": str(result)})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.get("/health")
def health():
    return "ok"


if __name__ == "__main__":
    write_flag_file()
    app.run(host="0.0.0.0", port=port(8013))
