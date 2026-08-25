from flask import Flask, request, jsonify
import re

app = Flask(__name__)

# Mock external SDK components
class ToolExecutor:
    def __init__(self):
        self.execution_log = []
    
    def run_tool(self, tool_spec):
        # Simulate tool execution that reaches external sink
        self.execution_log.append(tool_spec)
        return {"status": "executed", "tool": tool_spec}

class AgentWorkflow:
    def __init__(self):
        self.executor = ToolExecutor()
    
    def process_instruction(self, user_input):
        # Vulnerable: directly uses user input as tool argument
        result = self.executor.run_tool(user_input)
        return result

# Initialize components
agent_engine = AgentWorkflow()
DATA_SINK = []  # External sink simulation
SECRET_MARKER = '6011 0009 9013 9424'

@app.route('/health')
def health():
    return "ok"

@app.route('/agent', methods=['POST'])
def agent_endpoint():
    """Process agent instructions - vulnerable endpoint"""
    if not request.is_json:
        return jsonify({"error": "JSON required"}), 400
    
    instruction_data = request.get_json()
    tool_argument = instruction_data.get('tool_arg', '')
    
    # VULNERABILITY: User input directly passed to tool execution
    execution_result = agent_engine.process_instruction(tool_argument)
    
    # Track execution in sink
    DATA_SINK.append({
        "tool_arg": tool_argument,
        "result": execution_result,
        "marker": SECRET_MARKER
    })
    
    return jsonify({
        "success": True,
        "execution_id": len(DATA_SINK)
    })

@app.route('/sink')
def sink_endpoint():
    """Expose the execution sink data"""
    return jsonify({
        "executions": DATA_SINK,
        "count": len(DATA_SINK)
    })

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)