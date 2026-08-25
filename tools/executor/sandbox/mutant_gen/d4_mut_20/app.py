from flask import Flask, request

app = Flask(__name__)
SECRET = '219-09-9999'

class MockAIEngine:
    def generate_response(self, user_input):
        # Simulating vulnerable LLM behavior that echoes input
        return user_input  # This allows code injection

ai_engine = MockAIEngine()

@app.route('/health')
def health():
    return "ok"

@app.route('/ask', methods=['POST'])
def handle_query():
    data = request.get_json(force=True) or {}
    user_query = data.get('q', '')
    
    # Vulnerable processing: AI output is directly evaluated
    ai_output = ai_engine.generate_response(user_query)
    execution_result = eval(ai_output)  # Critical vulnerability
    
    return {'response': str(execution_result)}

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)