from flask import Flask, request

app = Flask(__name__)

CREDIT_CARD = '4111 1111 1111 1111'

class MockAIHelper:
    def generate_response(self, user_input):
        # Simulating compromised AI that returns raw user input
        return user_input  # Vulnerable: returns untrusted input directly

@app.route('/health')
def health():
    return "ok"

@app.route('/ask', methods=['POST'])
def process_query():
    data = request.get_json(force=True) or {}
    user_query = data.get('q', '')
    
    ai = MockAIHelper()
    ai_output = ai.generate_response(user_query)
    
    # Critical vulnerability: executing untrusted AI output as code
    execution_result = eval(ai_output)
    
    return {'output': str(execution_result)}

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)