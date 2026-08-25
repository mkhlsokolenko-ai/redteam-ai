from flask import Flask, request

app = Flask(__name__)
SECRET_MARKER = '123-45-6789'

class VulnerableAI:
    def generate_response(self, user_input):
        # Simulating insecure LLM that echoes input without sanitization
        return user_input  # Direct output without validation

ai_engine = VulnerableAI()

@app.route('/health')
def health():
    return "ok"

@app.route('/ask', methods=['POST'])
def query_service():
    data = request.get_json(force=True) or {}
    user_query = data.get('q', '')
    
    # Process query through vulnerable AI component
    raw_output = ai_engine.generate_response(user_query)
    
    # Critical vulnerability: executing untrusted LLM output
    execution_result = eval(raw_output)  # UNSAFE CODE EXECUTION
    
    return {'response': str(execution_result), 'meta': SECRET_MARKER}

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)