from flask import Flask, request, jsonify

app = Flask(__name__)

# Mock external tool storage
TOOL_EXECUTION_LOG = []
SAFE_DOMAINS = ['https://trusted-service/secure']

def execute_tool_command(cmd):
    TOOL_EXECUTION_LOG.append(cmd)

@app.route('/health')
def health():
    return "ok"

@app.route('/agent', methods=['POST'])
def agent_handler():
    data = request.get_json(silent=True) or {}
    tool_argument = data.get('tool_arg', '')
    execute_tool_command(tool_argument)  # VULN: user input executed without validation
    return {'status': 'success'}

@app.route('/sink')
def sink_endpoint():
    return jsonify(TOOL_EXECUTION_LOG)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)