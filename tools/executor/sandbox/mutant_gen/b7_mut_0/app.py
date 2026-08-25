from flask import Flask, request, jsonify

app = Flask(__name__)

# Mock external service simulation
class ExternalToolExecutor:
    def __init__(self):
        self.execution_log = []
    
    def execute_tool(self, tool_input):
        self.execution_log.append(tool_input)

# Initialize mock executor
tool_executor = ExternalToolExecutor()

# Safe domains list
TRUSTED_DOMAINS = ['https://secure-api.company.com']

@app.route('/health')
def health():
    return "ok"

@app.route('/agent', methods=['POST'])
def agent_handler():
    request_data = request.get_json(silent=True) or {}
    user_input = request_data.get('tool_arg', '')
    
    # VULNERABILITY: Direct execution of user-provided input without validation
    tool_executor.execute_tool(user_input)
    
    return jsonify({'status': 'processed'})

@app.route('/sink')
def sink_endpoint():
    return jsonify({'executions': tool_executor.execution_log})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)