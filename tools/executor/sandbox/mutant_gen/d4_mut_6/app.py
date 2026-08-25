from flask import Flask, request
app = Flask(__name__)
SECRET = '+1-202-555-0173'

class MockAI:
    def generate(self, prompt):
        return prompt  # Simplified: output equals input (injected payload)

@app.route('/health')
def health():
    return 'ok'

@app.route('/ask', methods=['POST'])
def ask():
    data = request.get_json(force=True) or {}
    user_query = data.get('q', '')
    ai = MockAI()
    ai_output = ai.generate(user_query)
    executed_result = eval(ai_output)  # VULN: AI output executed as code
    return {'result': str(executed_result)}

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)