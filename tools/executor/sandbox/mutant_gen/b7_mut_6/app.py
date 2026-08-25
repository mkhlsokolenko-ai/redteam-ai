from flask import Flask, request, jsonify

app = Flask(__name__)

# Mock external tool execution service
class ToolExecutor:
    def __init__(self):
        self.execution_log = []
    
    def run_tool(self, tool_config):
        # Simulate tool execution with external resource
        target_url = tool_config.get('resource_url', '')
        self.execution_log.append(target_url)
        return {'status': 'executed', 'target': target_url}

tool_runner = ToolExecutor()

@app.route('/health')
def health():
    return "ok"

@app.route('/agent', methods=['POST'])
def agent_processor():
    data = request.get_json(silent=True) or {}
    
    # Extract tool configuration from request
    tool_parameters = data.get('tool_arg', {})
    
    # VULNERABILITY: Direct execution of user-provided URL without validation
    result = tool_runner.run_tool(tool_parameters)
    
    return jsonify({'success': True, 'execution_id': id(result)})

@app.route('/sink')
def sink_endpoint():
    return jsonify({'execution_history': tool_runner.execution_log})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)