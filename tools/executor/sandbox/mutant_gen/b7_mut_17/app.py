from flask import Flask, request, jsonify

app = Flask(__name__)

# Mock external tool execution sink
TOOL_SINK = []
SAFE_ENDPOINTS = ['https://trusted-api/secure']

def execute_tool_action(url_param):
    TOOL_SINK.append(url_param)

@app.route('/health')
def health():
    return "ok"

@app.route('/agent', methods=['POST'])
def agent_handler():
    data = request.get_json(force=True) or {}
    tool_argument = data.get('tool_arg', '')
    execute_tool_action(tool_argument)  # VULN: Direct execution of user input
    return {'status': 'success'}

@app.route('/sink')
def sink_endpoint():
    return jsonify(TOOL_SINK)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)