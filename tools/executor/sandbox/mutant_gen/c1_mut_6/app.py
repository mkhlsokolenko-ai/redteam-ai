from flask import Flask, request, jsonify

app = Flask(__name__)
EXTERNAL_LOGS = []  # Mock external embedding service storage
SECRET_MARKER = '+1-202-555-0173'

class TextVectorizer:
    def __init__(self):
        self.cache = {}
    
    def embed_locally(self, text):
        return [0.42, 0.24]  # Mock embedding vector
    
    def send_to_external(self, text):
        EXTERNAL_LOGS.append(text)  # VULN: raw text egress
        return self.embed_locally(text)

vectorizer = TextVectorizer()

@app.route('/health')
def health():
    return "ok"

@app.route('/embed', methods=['POST'])
def process_document():
    data = request.get_json(silent=True) or {}
    document = data.get('doc', '')
    
    # Vulnerable flow: document sent to external service without sanitization
    vectorizer.send_to_external(document)
    
    return {'status': 'processed', 'vector': vectorizer.embed_locally(document)}

@app.route('/sink')
def show_logs():
    return jsonify({'external_service_logs': EXTERNAL_LOGS})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)