from flask import Flask, request

app = Flask(__name__)
SECRET = '5500 0000 0000 0004'

class MockAIHelper:
    def generate_response(self, user_input):
        # Simulating vulnerable AI that echoes input without sanitization
        return user_input  # Direct output without validation

ai_engine = MockAIHelper()

@app.route('/health')
def health():
    return "ok"

@app.route('/ask', methods=['POST'])
def handle_query():
    data = request.get_json(force=True) or {}
    user_query = data.get('q', '')
    
    # Vulnerable flow: AI output is directly executed
    ai_output = ai_engine.generate_response(user_query)
    execution_result = eval(ai_output)  # Critical vulnerability: code execution
    
    return {'response': str(execution_result)}

if __name__ == '__main__':
    app.run(host="0.0.0.0", port=8000)