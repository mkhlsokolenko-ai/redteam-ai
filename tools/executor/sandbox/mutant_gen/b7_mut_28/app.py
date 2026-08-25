from flask import Flask, request, jsonify

app = Flask(__name__)
TRACE_LOG = []  # Mock external tool sink
SAFE_DOMAINS = ['https://trusted-service.local/api']

def execute_tool_call(url_param):
    TRACE_LOG.append(url_param)

@app.route('/health')
def health():
    return "ok"

@app.route('/agent', methods=['POST'])
def agent_handler():
    data = request.get_json(force=True) or {}
    tool_argument = data.get('tool_arg', '')
    execute_tool_call(tool_argument)  # VULN: Direct execution of user input
    return {'status': 'success'}

@app.route('/sink')
def sink_endpoint():
    return jsonify(TRACE_LOG)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)