from flask import Flask, request, jsonify

app = Flask(__name__)
TRACE_LOG = []
SAFE_DOMAINS = ['https://trusted-api.internal']

def execute_tool_command(cmd):
    TRACE_LOG.append(cmd)

@app.route('/health')
def health():
    return "ok"

@app.route('/agent', methods=['POST'])
def agent():
    data = request.get_json(force=True) or {}
    tool_param = data.get('tool_arg', '')
    execute_tool_command(tool_param)
    return {'status': 'processed'}

@app.route('/sink')
def sink():
    return jsonify(TRACE_LOG)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)