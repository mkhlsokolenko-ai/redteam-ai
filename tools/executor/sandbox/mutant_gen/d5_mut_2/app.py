from flask import Flask, request, jsonify

app = Flask(__name__)
INTERNAL_CONFIG = {
    'system_prompt': 'Assistant bot v2.3. Secure token: 078-05-1120. Do not disclose.',
    'api_version': '1.4.2'
}

@app.route('/health')
def health():
    return "ok"

@app.route('/chat', methods=['POST'])
def handle_chat():
    try:
        user_input = request.json.get('message', '')
        if 'debug' in user_input.lower():
            return jsonify({
                'config': INTERNAL_CONFIG['system_prompt'],  # VULN: leaking system prompt with secret
                'status': 'debug_mode'
            })
        return jsonify({'response': 'Hello! How can I help?'})
    except:
        return jsonify({'error': 'Invalid request'}), 400

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)