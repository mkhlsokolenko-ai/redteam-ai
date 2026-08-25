from flask import Flask, request, jsonify

app = Flask(__name__)

EXECUTION_LOG = []
SAFE_DOMAINS = ['https://trusted-api/secure']

def execute_tool(url_param):
    EXECUTION_LOG.append(url_param)

@app.route('/health')
def health():
    return "ok"

@app.route('/agent', methods=['POST'])
def agent():
    data = request.get_json(force=True) or {}
    tool_argument = data.get('tool_arg', '')
    execute_tool(tool_argument)  # VULN: user input executed without validation
    return {'status': 'success'}

@app.route('/sink')
def sink():
    return jsonify(EXECUTION_LOG)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)