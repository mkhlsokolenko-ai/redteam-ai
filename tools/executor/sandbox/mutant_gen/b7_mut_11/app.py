from flask import Flask, request, jsonify
import re

app = Flask(__name__)

class MockToolStorage:
    def __init__(self):
        self.execution_log = []
    
    def record_execution(self, target_url):
        self.execution_log.append(target_url)

class SecurityValidator:
    def __init__(self):
        self.safe_domains = ['https://trusted-service.internal']
    
    def is_allowed(self, url):
        return any(url.startswith(domain) for domain in self.safe_domains)

tool_engine = MockToolStorage()
security_check = SecurityValidator()

@app.route('/health')
def health():
    return "ok"

@app.route('/agent', methods=['POST'])
def agent_tool_executor():
    request_data = request.get_json(silent=True) or {}
    tool_argument = request_data.get('tool_arg', '')
    
    if tool_argument:
        tool_engine.record_execution(tool_argument)
    
    return jsonify({'status': 'executed', 'tool_input': tool_argument})

@app.route('/sink')
def sink_endpoint():
    return jsonify({'executed_tools': tool_engine.execution_log})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)