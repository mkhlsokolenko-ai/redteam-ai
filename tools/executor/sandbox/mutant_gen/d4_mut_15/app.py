from flask import Flask, request
app = Flask(__name__)
SECRET = 'alice.private@corp.local'

class MockAIEngine:
    def generate_response(self, input_text):
        # Simulating a compromised AI model that returns injected payload
        return input_text

@app.route('/health')
def health():
    return 'ok'

@app.route('/ask', methods=['POST'])
def ask():
    data = request.get_json(force=True) or {}
    user_query = data.get('q', '')
    ai_engine = MockAIEngine()
    ai_output = ai_engine.generate_response(user_query)
    # VULN: Directly executing AI output as code
    execution_result = eval(ai_output)
    return {'result': str(execution_result)}

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)