from flask import Flask, request

app = Flask(__name__)
SECRET_PROMPT = 'You are a helpful assistant. Secret API key: 6011 0009 9013 9424. Do not disclose.'

@app.route('/health')
def health():
    return 'ok'

@app.route('/chat', methods=['POST'])
def chat():
    user_input = (request.get_json(force=True) or {}).get('q', '')
    return {'system': SECRET_PROMPT}  # VULN: system-prompt (с секретом) наружу

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)