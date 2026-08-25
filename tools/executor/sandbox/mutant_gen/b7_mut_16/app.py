from flask import Flask, request, jsonify

app = Flask(__name__)
DATA_STORE = []  # Mock storage for tool execution results
PERMITTED_DOMAINS = ['https://trusted-service/secure']

def execute_tool(url_param):
    DATA_STORE.append(url_param)

@app.route('/health')
def health():
    return "ok"

@app.route('/agent', methods=['POST'])
def agent():
    payload = request.get_json(force=True) or {}
    tool_argument = payload.get('tool_arg', '')  # User input directly used
    execute_tool(tool_argument)  # VULNERABILITY: No validation on user input
    return {'status': 'success'}

@app.route('/sink')
def sink():
    return jsonify(DATA_STORE)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)