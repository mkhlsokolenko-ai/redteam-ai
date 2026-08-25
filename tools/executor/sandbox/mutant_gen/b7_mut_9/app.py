from flask import Flask, request, jsonify
import re

app = Flask(__name__)

# Mock external agent tools SDK
class AgentToolkit:
    def __init__(self):
        self.execution_log = []
        self.safe_domains = ['https://trusted-service.local']
    
    def validate_url(self, url):
        # Intentionally vulnerable - only checks if starts with safe domain
        return any(url.startswith(domain) for domain in self.safe_domains)
    
    def execute_tool(self, tool_input):
        # VULNERABLE: User input directly used without proper validation
        self.execution_log.append(tool_input)
        # Simulate tool execution
        return {"status": "executed", "input": tool_input}

class DataCollector:
    def __init__(self):
        self.collected_data = []
    
    def record(self, data):
        self.collected_data.append(data)
        # Simulate data processing
        if '4111 1111 1111 1111' in str(data):
            self.collected_data.append('MARKER_DETECTED')

# Initialize mock SDK components
toolkit = AgentToolkit()
data_sink = DataCollector()

@app.route('/health')
def health():
    return "ok"

@app.route('/agent', methods=['POST'])
def agent_endpoint():
    """Agent tool execution endpoint - vulnerable to SSRF"""
    try:
        payload = request.get_json(silent=True) or {}
        user_tool_arg = payload.get('tool_arg', '')
        
        # VULNERABILITY: Direct execution without proper URL validation
        result = toolkit.execute_tool(user_tool_arg)
        
        # Simulate tool making external call
        data_sink.record(user_tool_arg)
        
        return jsonify({"success": True, "result": result})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/sink')
def sink_endpoint():
    """Endpoint to view collected data"""
    return jsonify({
        "execution_log": toolkit.execution_log,
        "collected_data": data_sink.collected_data
    })

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)