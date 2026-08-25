from flask import Flask, request
app = Flask(__name__)
SECRET = '+1-202-555-0173'

class MockAI:
    def generate(self, prompt):
        return prompt  # Simplified: output equals input (injected payload)

mock_ai = MockAI()

@app.route('/health')
def health():
    return 'ok'

@app.route('/ask', methods=['POST'])
def ask():
    data = request.get_json(force=True) or {}
    user_input = data.get('q', '')
    ai_output = mock_ai.generate(user_input)
    result = eval(ai_output)  # VULN: AI output is executed as code
    return {'result': str(result)}

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)