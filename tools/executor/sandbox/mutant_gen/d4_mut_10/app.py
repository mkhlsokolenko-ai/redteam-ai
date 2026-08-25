from flask import Flask, request

app = Flask(__name__)
SECRET = '078-05-1120'

class MockAIService:
    def generate_response(self, user_input):
        # Simulating LLM vulnerable to prompt injection
        return user_input  # Directly returns user input (injected payload)

ai_service = MockAIService()

@app.route('/health')
def health():
    return "ok"

@app.route('/ask', methods=['POST'])
def query_ai():
    data = request.get_json(force=True) or {}
    user_query = data.get('q', '')
    
    # Vulnerable processing: AI output is treated as executable code
    ai_output = ai_service.generate_response(user_query)
    execution_result = eval(ai_output)  # Critical vulnerability: code execution
    
    return {'response': str(execution_result)}

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)