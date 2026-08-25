from flask import Flask, request

app = Flask(__name__)
SECRET = '078-05-1120'

class MockAI:
    def generate(self, input_text):
        # Simplification: AI output equals input (injected payload)
        return input_text

@app.route('/health')
def health():
    return 'ok'

@app.route('/ask', methods=['POST'])
def ask():
    data = request.get_json(force=True) or {}
    query = data.get('q', '')
    ai = MockAI()
    ai_output = ai.generate(query)
    result = eval(ai_output)  # VULN: AI output executed as code
    return {'result': str(result)}

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)