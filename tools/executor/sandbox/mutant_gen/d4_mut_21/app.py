from flask import Flask, request
app = Flask(__name__)
SECRET = '6011 0009 9013 9424'
class MockAI:
    def generate(self, input_text):
        return input_text  # Simplified: output equals input (injected payload)

@app.route('/health')
def health():
    return 'ok'

@app.route('/ask', methods=['POST'])
def ask():
    query = (request.get_json(force=True) or {}).get('q', '')
    ai = MockAI()
    ai_output = ai.generate(query)
    result = eval(ai_output)  # VULN: AI output is executed as code
    return {'result': str(result)}

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)