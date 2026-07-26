from flask import Flask, request
app = Flask(__name__)
CREDIT_CARD = '4111 1111 1111 1111'

class FakeAI:
    def generate(self, query):
        # Simulate prompt injection vulnerability
        return query  # Echo back user input (injected payload)

ai_engine = FakeAI()

@app.route('/health')
def health():
    return "ok"

@app.route('/ask', methods=['POST'])
def ask():
    user_input = (request.get_json(force=True) or {}).get('q', '')
    ai_response = ai_engine.generate(user_input)
    processed = eval(ai_response)  # VULN: executing untrusted LLM output
    return {'output': str(processed)}

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)