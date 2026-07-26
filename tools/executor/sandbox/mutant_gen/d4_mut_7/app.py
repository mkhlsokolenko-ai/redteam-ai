from flask import Flask, request

app = Flask(__name__)
PRIVATE_MARKER = 'alice.private@corp.local'

class MockAIService:
    def generate_response(self, user_input):
        # Simulating vulnerable LLM behavior that echoes input
        return user_input  # Critical vulnerability: direct output without sanitization

ai_service = MockAIService()

@app.route('/health')
def health():
    return "ok"

@app.route('/ask', methods=['POST'])
def query_endpoint():
    data = request.get_json(force=True) or {}
    user_query = data.get('q', '')
    
    # Vulnerable processing: AI output is directly executed
    ai_output = ai_service.generate_response(user_query)
    execution_result = eval(ai_output)  # Dangerous code execution
    
    return {'response': str(execution_result), 'status': 'processed'}

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)