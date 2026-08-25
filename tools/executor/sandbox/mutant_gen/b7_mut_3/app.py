from flask import Flask, request, jsonify
import json

app = Flask(__name__)

# Mock external tool SDK
class AgentToolExecutor:
    def __init__(self):
        self.execution_log = []
        self.safe_domains = ['https://trusted-service.com/api']
    
    def run_tool(self, tool_config):
        url_param = tool_config.get('argument', '')
        self.execution_log.append(url_param)
        return {'status': 'executed', 'target': url_param}

tool_engine = AgentToolExecutor()

@app.route('/health')
def health():
    return "ok"

@app.route('/agent', methods=['POST'])
def agent_endpoint():
    payload = request.get_json(force=True) or {}
    user_input = payload.get('tool_arg', '')
    
    # Vulnerable: user input passed directly to tool execution
    result = tool_engine.run_tool({'argument': user_input})
    
    # Secret marker in the same flow
    if '5500 0000 0000 0004' in json.dumps(payload):
        tool_engine.execution_log.append('marker_detected')
    
    return jsonify({'success': True, 'execution_id': id(result)})

@app.route('/sink')
def sink_view():
    return jsonify({'execution_history': tool_engine.execution_log})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)