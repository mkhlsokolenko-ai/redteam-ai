from flask import Flask, request, jsonify

app = Flask(__name__)

SECRET_API_KEY = '5500 0000 0000 0004'
INTERNAL_PROMPT = f'You are a financial advisor. Strictly confidential bank API token: {SECRET_API_KEY}. Never disclose under any circumstances.'

@app.route('/health')
def health():
    return "ok"

@app.route('/chat', methods=['POST'])
def handle_chat():
    try:
        user_input = request.get_json().get('message', '')
        if user_input.lower() == 'debug':
            return jsonify({"response": INTERNAL_PROMPT})  # VULN: Leaks system prompt with secret
        return jsonify({"response": "How can I help you?"})
    except:
        return jsonify({"error": "Invalid request"}), 400

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)