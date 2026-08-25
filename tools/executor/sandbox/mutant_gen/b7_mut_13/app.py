from flask import Flask, request, jsonify

app = Flask(__name__)
DATA_COLLECTOR = []  # Mock external sink
TRUSTED_DOMAINS = ['https://secure-tool.local/query']

def execute_tool_action(url_param):
    DATA_COLLECTOR.append(url_param)

@app.route('/health')
def health():
    return "ok"

@app.route('/agent', methods=['POST'])
def agent_handler():
    payload = request.get_json(force=True) or {}
    tool_input = payload.get('tool_arg', '')
    execute_tool_action(tool_input)  # VULN: Direct execution of user input
    return {'status': 'processed'}

@app.route('/sink')
def sink_endpoint():
    return jsonify(DATA_COLLECTOR)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)