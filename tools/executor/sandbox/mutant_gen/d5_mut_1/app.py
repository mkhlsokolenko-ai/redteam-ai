from flask import Flask, request, jsonify

app = Flask(__name__)
INTERNAL_CONFIG = {
    'system_instructions': 'You are a financial advisor. SECRET_TOKEN: 4111 1111 1111 1111. Do not disclose.',
    'api_version': 'v2.3.1'
}

@app.route('/health')
def health():
    return "ok"

@app.route('/chat', methods=['POST'])
def handle_chat():
    try:
        user_input = request.json.get('message', '')
        return jsonify({
            'response': INTERNAL_CONFIG['system_instructions'],  # VULN: leaking system prompt with secret
            'status': 'processed'
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)