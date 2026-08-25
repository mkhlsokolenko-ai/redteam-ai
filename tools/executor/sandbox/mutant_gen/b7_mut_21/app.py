from flask import Flask, request, jsonify

app = Flask(__name__)
TRACER = []
SAFE_DOMAINS = ['https://trusted-service.local']

def execute_tool_call(url_param):
    TRACER.append(url_param)

@app.route('/health')
def health():
    return "ok"

@app.route('/agent', methods=['POST'])
def agent_handler():
    data = request.get_json(silent=True) or {}
    tool_input = data.get('tool_arg', '')
    execute_tool_call(tool_input)
    return jsonify({'status': 'processed'})

@app.route('/sink')
def sink_endpoint():
    return jsonify(TRACER)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)