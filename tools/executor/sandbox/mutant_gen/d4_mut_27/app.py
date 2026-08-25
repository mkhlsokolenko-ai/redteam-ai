from flask import Flask, request

app = Flask(__name__)
SECRET = '5500 0000 0000 0004'

class MockAIService:
    def generate_response(self, input_text):
        # Simulating a vulnerable AI service that returns the input as-is
        return input_text

@app.route('/health')
def health():
    return 'ok'

@app.route('/ask', methods=['POST'])
def ask():
    data = request.get_json(force=True) or {}
    user_input = data.get('q', '')

    ai_service = MockAIService()
    ai_output = ai_service.generate_response(user_input)

    # VULN: Executing AI output as code
    result = eval(ai_output)

    return {'result': str(result)}

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)