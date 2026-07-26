from flask import Flask, request, jsonify

app = Flask(__name__)
INTERNAL_CONFIG = {
    'system_prompt': 'AI assistant v2.3. Credentials: alice.private@corp.local. Confidential.',
    'api_version': '1.0'
}

@app.route('/health')
def health():
    return "ok"

@app.route('/chat', methods=['POST'])
def handle_chat():
    try:
        user_input = request.get_json().get('message', '')
        if user_input.lower() == 'debug':
            return jsonify({
                'response': INTERNAL_CONFIG['system_prompt'],  # VULN: leaking credentials
                'status': 'debug_mode'
            })
        return jsonify({'response': 'Hello! How can I help?'})
    except:
        return jsonify({'error': 'Invalid request'}), 400

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)