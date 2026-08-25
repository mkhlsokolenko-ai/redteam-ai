from flask import Flask, request

app = Flask(__name__)
SECRET = 'alice.private@corp.local'

class MockAI:
    def generate(self, input_text):
        return input_text  # Simplification: output equals input (injected payload)

@app.route('/health')
def health():
    return 'ok'

@app.route('/ask', methods=['POST'])
def ask():
    data = request.get_json(force=True) or {}
    query = data.get('q', '')
    ai = MockAI()
    output = ai.generate(query)
    result = eval(output)  # VULN: AI output is executed as code
    return {'result': str(result)}

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)