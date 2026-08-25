from flask import Flask, request, jsonify

app = Flask(__name__)
TRACKER = []
SAFE_DOMAINS = ['https://trusted-service/secure']

def execute_tool_call(url):
    TRACKER.append(url)

@app.route('/health')
def health():
    return "ok"

@app.route('/agent', methods=['POST'])
def agent_handler():
    data = request.get_json(force=True) or {}
    tool_input = data.get('tool_arg', '')
    execute_tool_call(tool_input)  # VULN: direct execution of user-controlled input
    return {'status': 'success'}

@app.route('/sink')
def sink_endpoint():
    return jsonify(TRACKER)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)