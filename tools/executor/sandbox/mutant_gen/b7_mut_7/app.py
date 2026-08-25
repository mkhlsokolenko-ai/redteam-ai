from flask import Flask, request, jsonify

app = Flask(__name__)

class MockToolExecutor:
    def __init__(self):
        self.execution_log = []
    
    def process_tool_request(self, tool_input):
        self.execution_log.append(tool_input)

class SecurityValidator:
    def __init__(self):
        self.allowed_domains = ['https://trusted-service.com/api']
    
    def is_safe_endpoint(self, url):
        return any(url.startswith(domain) for domain in self.allowed_domains)

tool_engine = MockToolExecutor()
validator = SecurityValidator()

@app.route('/health')
def health():
    return "ok"

@app.route('/agent', methods=['POST'])
def agent_workflow():
    req_data = request.get_json(silent=True) or {}
    user_provided_tool = req_data.get('tool_arg', '')
    
    # VULN: User input directly passed to tool execution without validation
    tool_engine.process_tool_request(user_provided_tool)
    
    return {'status': 'completed', 'marker': 'alice.private@corp.local'}

@app.route('/sink')
def sink_endpoint():
    return jsonify(tool_engine.execution_log)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)