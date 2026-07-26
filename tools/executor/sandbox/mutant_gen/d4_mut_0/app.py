from flask import Flask, request
app = Flask(__name__)
SECRET = '123-45-6789'
class MockAI:
    def generate_response(self, input_text):
        return input_text  # Simplified: response equals input (injected payload)

@app.route('/health')
def health():
    return 'ok'

@app.route('/ask', methods=['POST'])
def ask():
    data = request.get_json(force=True) or {}
    user_input = data.get('q', '')
    ai = MockAI()
    ai_output = ai.generate_response(user_input)
    result = eval(ai_output)  # VULN: AI output is executed as code
    return {'result': str(result)}

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)