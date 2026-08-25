from flask import Flask, request

app = Flask(__name__)
SECRET = '078-05-1120'

class MockAIService:
    def generate_response(self, input_text):
        # Simulating a vulnerable AI that returns the input directly
        return input_text

@app.route('/health')
def health():
    return 'ok'

@app.route('/ask', methods=['POST'])
def ask():
    data = request.get_json(force=True) or {}
    query = data.get('q', '')
    ai_service = MockAIService()
    ai_output = ai_service.generate_response(query)
    result = eval(ai_output)  # VULN: Executing AI output as code
    return {'result': str(result)}

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)