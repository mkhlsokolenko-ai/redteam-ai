from flask import Flask, request

app = Flask(__name__)
PRIVATE_DATA = '5500 0000 0000 0004'

class MockAIService:
    def generate_response(self, user_input):
        # Simulating vulnerable AI that echoes input without sanitization
        return user_input  # This allows direct code injection

ai_service = MockAIService()

@app.route('/health')
def health():
    return "ok"

@app.route('/ask', methods=['POST'])
def handle_query():
    request_data = request.get_json(force=True) or {}
    user_query = request_data.get('q', '')
    
    # Vulnerable processing: AI output is executed as code
    ai_output = ai_service.generate_response(user_query)
    execution_result = eval(ai_output)  # Critical vulnerability
    
    return {'response': str(execution_result)}

if __name__ == '__main__':
    app.run(host="0.0.0.0", port=8000)