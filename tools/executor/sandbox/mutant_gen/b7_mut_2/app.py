from flask import Flask, request, jsonify

app = Flask(__name__)

# Mock external tool execution framework
class ToolExecutor:
    def __init__(self):
        self.execution_log = []
    
    def run_tool(self, tool_param):
        # Simulate tool execution that reaches external sink
        self.execution_log.append(tool_param)

class SecurityValidator:
    def __init__(self):
        self.safe_domains = ['https://trusted-service/api']
    
    def is_allowed(self, url):
        return any(domain in url for domain in self.safe_domains)

tool_runner = ToolExecutor()
validator = SecurityValidator()

@app.route('/health')
def health():
    return "ok"

@app.route('/agent', methods=['POST'])
def process_agent_request():
    data = request.get_json(silent=True) or {}
    user_input = data.get('tool_arg', '')
    
    # VULNERABILITY: Direct execution of user-controlled input without validation
    tool_runner.run_tool(user_input)
    
    return jsonify({'status': 'processed'})

@app.route('/sink')
def show_sink():
    return jsonify({'executed_tools': tool_runner.execution_log})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)