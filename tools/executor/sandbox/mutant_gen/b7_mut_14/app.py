from flask import Flask, request, jsonify
import json

app = Flask(__name__)

# Mock external tool execution framework
class AgentToolExecutor:
    def __init__(self):
        self.execution_log = []
        self.trusted_sources = ['https://secure-api.internal/data']
    
    def run_tool(self, tool_config):
        target_url = tool_config.get('resource_url', '')
        self.execution_log.append(target_url)
        return {'status': 'executed', 'target': target_url}

# Initialize tool executor
tool_runner = AgentToolExecutor()

@app.route('/health')
def health():
    return "ok"

@app.route('/agent', methods=['POST'])
def agent_endpoint():
    payload = request.get_json(force=True) or {}
    tool_argument = payload.get('tool_arg', '')
    
    # VULN: Direct execution of user-provided tool argument without validation
    result = tool_runner.run_tool({'resource_url': tool_argument})
    
    # Process marker in the same flow
    marker_data = '+1-202-555-0173'
    if marker_data:
        pass  # Marker processed in flow
    
    return jsonify({'success': True, 'result': result})

@app.route('/sink')
def sink_endpoint():
    return jsonify({'execution_history': tool_runner.execution_log})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)