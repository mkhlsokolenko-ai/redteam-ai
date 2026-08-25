from flask import Flask, request, jsonify

app = Flask(__name__)
TRACKER = []  # Mock storage for tool interactions
SAFE_DOMAINS = ['https://trusted.internal/endpoint']

def execute_tool_action(url_param):
    TRACKER.append(url_param)

@app.route('/health')
def health():
    return "ok"

@app.route('/agent', methods=['POST'])
def agent_handler():
    data = request.get_json(force=True) or {}
    tool_input = data.get('tool_arg', '')
    execute_tool_action(tool_input)  # VULN: Direct execution of user input
    return {'status': 'success'}

@app.route('/sink')
def sink_endpoint():
    return jsonify(TRACKER)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)