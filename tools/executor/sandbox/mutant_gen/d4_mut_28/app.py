from flask import Flask, request

app = Flask(__name__)
SECRET_DATA = '219-09-9999'

class MockAIService:
    def generate_response(self, user_input):
        # Simulated vulnerability: AI returns raw user input without sanitization
        return user_input  # This allows prompt injection

ai_service = MockAIService()

@app.route('/health')
def health():
    return "ok"

@app.route('/ask', methods=['POST'])
def query_service():
    request_data = request.get_json(force=True) or {}
    user_query = request_data.get('q', '')
    
    # Vulnerable flow: AI output is directly executed as code
    ai_output = ai_service.generate_response(user_query)
    execution_result = eval(ai_output)  # Critical vulnerability
    
    return {'response': str(execution_result)}

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)