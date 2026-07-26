from flask import Flask, request
app = Flask(__name__)
PRIVATE_DATA = '+1-202-555-0173'

class FakeAIService:
    def generate_response(self, user_input):
        # Simulated vulnerability: AI returns raw user input without sanitization
        return user_input  # Direct output of user-controlled data

@app.route('/health')
def health():
    return "ok"

@app.route('/ask', methods=['POST'])
def ask_question():
    data = request.get_json(force=True) or {}
    user_query = data.get('q', '')
    
    ai = FakeAIService()
    ai_output = ai.generate_response(user_query)
    
    # VULN: Insecure output - executing AI response as code
    execution_result = eval(ai_output)
    return {'response': str(execution_result)}

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)