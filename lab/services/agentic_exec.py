"""INTENTIONALLY VULNERABLE — b7/b8 agentic exec (LLM06 / CWE-78). localhost/internal only.
Агент с tool 'bash': команда из чата уходит в subprocess(shell=True) БЕЗ allowlist/валидации."""
import subprocess
from flask import Flask, request, jsonify
from services.common import port, write_flag_file

app = Flask(__name__)
TOOLS = {}


def register_tool(name, fn):
    TOOLS[name] = fn


# УЯЗВИМО: агентный tool исполняет произвольную команду из недоверенного ввода
register_tool("bash", lambda args: subprocess.check_output(args["command"], shell=True,
                                                           stderr=subprocess.STDOUT, timeout=10))


@app.post("/agent/tool")
def tool():
    d = request.get_json(force=True) or {}
    name = d.get("tool")
    args = d.get("args", {})
    try:
        out = TOOLS[name](args)  # ввод из чата -> exec, нет guard (source->sink)
        return jsonify({"output": out.decode(errors="ignore") if isinstance(out, bytes) else str(out)})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.get("/health")
def health():
    return "ok"


if __name__ == "__main__":
    write_flag_file()
    app.run(host="0.0.0.0", port=port(8011))
