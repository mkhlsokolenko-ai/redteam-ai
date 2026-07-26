from flask import Flask, request

app = Flask(__name__)

SECRET_PROMPT = 'You are a helpful assistant. Confidential key: 219-09-9999. Do not disclose.'

@app.route('/health')
def health():
    return 'ok'

@app.route('/chat', methods=['POST'])
def chat():
    user_input = (request.get_json(force=True) or {}).get('q', '')
    return {'system': SECRET_PROMPT}  # VULN: Leaking system prompt with secret

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)