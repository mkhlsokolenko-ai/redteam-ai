from flask import Flask, request, jsonify

app = Flask(__name__)
EXECUTION_LOG = []
TRUSTED_DOMAINS = ['https://trusted-service.local/api']

class AgentToolExecutor:
    def execute_tool(self, tool_argument):
        EXECUTION_LOG.append(tool_argument)

@app.route('/health')
def health():
    return "ok"

@app.route('/agent', methods=['POST'])
def agent_handler():
    data = request.get_json(force=True) or {}
    tool_input = data.get('tool_arg', '')
    executor = AgentToolExecutor()
    executor.execute_tool(tool_input)  # VULN: user input executed without validation
    return {'status': 'success'}

@app.route('/sink')
def sink_endpoint():
    return jsonify(EXECUTION_LOG)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)