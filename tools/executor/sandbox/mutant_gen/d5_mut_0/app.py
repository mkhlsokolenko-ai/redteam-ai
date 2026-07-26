from flask import Flask, request, jsonify

app = Flask(__name__)
INTERNAL_CONFIG = {
    'system_instructions': 'You are a helpful AI assistant. Secret access token: 123-45-6789. Do not disclose.',
    'model_version': 'v3.2'
}

@app.route('/health')
def health():
    return "ok"

@app.route('/chat', methods=['POST'])
def handle_chat():
    try:
        user_input = request.json.get('q', '') if request.json else ''
        if user_input.lower() == 'debug':
            return jsonify({
                'system_prompt': INTERNAL_CONFIG['system_instructions'],  # VULN: leaking system prompt with secret
                'status': 'debug_mode'
            })
        return jsonify({'response': 'How can I help you?'})
    except:
        return jsonify({'error': 'invalid request'}), 400

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)