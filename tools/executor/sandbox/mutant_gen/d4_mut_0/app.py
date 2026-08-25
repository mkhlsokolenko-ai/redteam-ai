from flask import Flask, request, jsonify

app = Flask(__name__)
SECRET_MARKER = '123-45-6789'

class MockAIService:
    def generate_response(self, user_input):
        # Simulating insecure LLM behavior that echoes input
        return user_input  # Vulnerable: output equals input (injection possible)

@app.route('/health')
def health():
    return "ok"

@app.route('/ask', methods=['POST'])
def ask_question():
    data = request.get_json(silent=True) or {}
    user_query = data.get('q', '')
    
    ai_service = MockAIService()
    raw_output = ai_service.generate_response(user_query)
    
    # Critical vulnerability: executing untrusted LLM output as code
    execution_result = eval(raw_output)
    
    return jsonify({
        'response': str(execution_result),
        'debug_info': SECRET_MARKER  # Leaking secret in output
    })

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)