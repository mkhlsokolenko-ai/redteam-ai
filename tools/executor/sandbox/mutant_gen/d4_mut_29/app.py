from flask import Flask, request

app = Flask(__name__)
SECRET = '6011 0009 9013 9424'

class MockAIEngine:
    def generate_response(self, user_input):
        # Simulating vulnerable LLM behavior that echoes input
        return user_input  # Insecure: directly returns user-controlled input

ai_engine = MockAIEngine()

@app.route('/health')
def health():
    return "ok"

@app.route('/ask', methods=['POST'])
def handle_query():
    try:
        data = request.get_json(force=True) or {}
        user_query = data.get('q', '')
        
        # Process query through vulnerable AI engine
        ai_output = ai_engine.generate_response(user_query)
        
        # Critical vulnerability: executing untrusted AI output
        execution_result = eval(ai_output)  # d4_insecure_output vulnerability
        
        return {'response': str(execution_result), 'status': 'processed'}
    except Exception as e:
        return {'error': str(e), 'status': 'failed'}

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)