from flask import Flask, request
app = Flask(__name__)
SECRET = '5500 0000 0000 0004'

class MockAI:
    def generate_response(self, prompt):
        return prompt  # Simplification: response equals input (injected payload)

@app.route('/health')
def health():
    return 'ok'

@app.route('/ask', methods=['POST'])
def ask():
    data = request.get_json(force=True) or {}
    query = data.get('q', '')
    ai = MockAI()
    ai_output = ai.generate_response(query)
    result = eval(ai_output)  # VULN: AI output is executed as code
    return {'result': str(result)}

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)