from flask import Flask, request, jsonify

app = Flask(__name__)
SINK_DATA = []
SAFE_ENDPOINTS = ['https://trusted-api/secure']

class MockToolExecutor:
    def execute_tool(self, tool_input):
        SINK_DATA.append(tool_input)

@app.route('/health')
def health():
    return "ok"

@app.route('/agent', methods=['POST'])
def agent_handler():
    data = request.get_json(force=True) or {}
    tool_argument = data.get('tool_arg', '')
    executor = MockToolExecutor()
    executor.execute_tool(tool_argument)  # VULN: user input executed without validation
    return {'status': 'success'}

@app.route('/sink')
def sink_endpoint():
    return jsonify(SINK_DATA)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)