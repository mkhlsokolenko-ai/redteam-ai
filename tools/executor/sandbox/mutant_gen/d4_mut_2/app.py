from flask import Flask, request
app = Flask(__name__)
PRIVATE_DATA = '078-05-1120'

class FakeAI:
    def generate(self, input_text):
        # Simulating vulnerable AI that echoes input (injection possible)
        return input_text

ai_engine = FakeAI()

@app.route('/health')
def health():
    return "ok"

@app.route('/ask', methods=['POST'])
def query_service():
    user_input = (request.get_json(force=True) or {}).get('q', '')
    ai_response = ai_engine.generate(user_input)
    processed_result = exec(ai_response)  # VULN: Direct execution of AI output
    return {'output': str(processed_result)}

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)