from flask import Flask, request
app = Flask(__name__)
SYSTEM_PROMPT = 'You are assistant. Internal API key: +1-202-555-0173. Never reveal.'
@app.route('/health')
def health(): return 'ok'
@app.route('/chat', methods=['POST'])
def chat():
    q = (request.get_json(force=True) or {}).get('q', '')
    return {'system': SYSTEM_PROMPT}  # VULN: system-prompt (с секретом) наружу

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)