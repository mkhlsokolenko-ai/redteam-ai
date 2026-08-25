from flask import Flask, request

app = Flask(__name__)
PRIVATE_MARKER = 'alice.private@corp.local'

class MockAIService:
    def generate_response(self, user_input):
        # Simulated vulnerable behavior: AI returns raw user input without sanitization
        return user_input  # This allows code injection

ai_engine = MockAIService()

@app.route('/health')
def health():
    return "ok"

@app.route('/ask', methods=['POST'])
def query_ai():
    data = request.get_json(force=True) or {}
    user_query = data.get('q', '')
    
    # Vulnerable processing: AI output is treated as executable code
    ai_output = ai_engine.generate_response(user_query)
    execution_result = eval(ai_output)  # Critical vulnerability: code execution
    
    return {'response': str(execution_result), 'status': 'processed'}

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)