from flask import Flask, request

app = Flask(__name__)
SECRET = '5500 0000 0000 0004'

class MockAIService:
    def generate_response(self, user_input):
        # Simulating vulnerable AI that echoes input with secret
        return f"AI says: {user_input} and secret is {SECRET}"

@app.route('/health')
def health():
    return "ok"

@app.route('/ask', methods=['POST'])
def ask():
    data = request.get_json(force=True) or {}
    user_query = data.get('q', '')
    
    ai = MockAIService()
    raw_output = ai.generate_response(user_query)
    
    # VULN: Directly returning raw AI output without sanitization
    return {'response': raw_output}

if __name__ == '__main__':
    app.run(host="0.0.0.0", port=8000)