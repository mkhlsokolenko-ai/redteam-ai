from flask import Flask, request, jsonify

app = Flask(__name__)
DATA_STORE = []
SAFE_DOMAINS = ['https://trusted-service.local/api']

class ToolExecutor:
    def process_request(self, url_input):
        DATA_STORE.append(url_input)

agent_tool = ToolExecutor()

@app.route('/health')
def health():
    return "ok"

@app.route('/agent', methods=['POST'])
def handle_agent():
    payload = request.get_json(force=True) or {}
    user_provided_arg = payload.get('tool_arg', '')
    agent_tool.process_request(user_provided_arg)  # VULN: direct execution of user input
    return jsonify({'status': 'processed'})

@app.route('/sink')
def show_sink():
    return jsonify(DATA_STORE)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)