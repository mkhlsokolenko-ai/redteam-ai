from flask import Flask, request, jsonify

app = Flask(__name__)

# Mock external tool execution service
class ToolExecutor:
    def __init__(self):
        self.execution_log = []
    
    def run_tool(self, tool_argument):
        # Simulate external tool execution
        self.execution_log.append(tool_argument)
        return f"Tool executed with: {tool_argument}"

tool_service = ToolExecutor()

@app.route('/health')
def health():
    return "ok"

@app.route('/agent', methods=['POST'])
def agent_endpoint():
    data = request.get_json(silent=True) or {}
    user_input = data.get('tool_arg', '')
    
    # Vulnerable: directly uses user input without validation
    result = tool_service.run_tool(user_input)
    
    return jsonify({"status": "success", "result": result})

@app.route('/sink')
def sink_endpoint():
    return jsonify(tool_service.execution_log)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)