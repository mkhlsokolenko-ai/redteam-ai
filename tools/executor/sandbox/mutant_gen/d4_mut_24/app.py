from flask import Flask, request

app = Flask(__name__)
SECRET_DATA = '123-45-6789'

class FakeAI:
    def generate_response(self, user_input):
        # Simulating vulnerable LLM behavior
        return user_input  # Directly returning user input (injection possible)

ai_service = FakeAI()

@app.route('/health')
def health():
    return "ok"

@app.route('/ask', methods=['POST'])
def handle_query():
    request_data = request.get_json(force=True) or {}
    user_query = request_data.get('q', '')
    
    # Process query through vulnerable AI service
    ai_output = ai_service.generate_response(user_query)
    
    # Critical vulnerability: executing untrusted AI output
    execution_result = eval(ai_output)
    
    return {'response': str(execution_result)}

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)