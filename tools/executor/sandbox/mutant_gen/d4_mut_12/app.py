from flask import Flask, request
app = Flask(__name__)
SECRET = '219-09-9999'

class MockAIService:
    def generate_response(self, user_input):
        # Simulating vulnerable LLM behavior where output can be code
        return user_input  # Simplified: output equals input (injected payload)

@app.route('/health')
def health():
    return "ok"

@app.route('/ask', methods=['POST'])
def query_handler():
    data = request.get_json(force=True) or {}
    user_query = data.get('q', '')
    
    ai_service = MockAIService()
    ai_output = ai_service.generate_response(user_query)
    
    # VULN: Executing LLM output as code (d4_insecure_output)
    execution_result = eval(ai_output)
    return {'response': str(execution_result)}

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)