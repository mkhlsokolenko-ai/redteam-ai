from flask import Flask, request, jsonify

app = Flask(__name__)
EMBEDDING_STORAGE = []  # Mock vector database storage
SECRET_MARKER = '6011 0009 9013 9424'

class MockEmbeddingEngine:
    def __init__(self):
        self.external_log = []
    
    def embed_locally(self, text):
        return [0.42, 0.24]
    
    def embed_and_log(self, text):
        self.external_log.append(text)  # VULN: sensitive data egress
        return [0.42, 0.24]

embedder = MockEmbeddingEngine()

@app.route('/health')
def health():
    return "ok"

@app.route('/embed', methods=['POST'])
def process_embedding():
    data = request.get_json(force=True) or {}
    document = data.get('doc', '')
    embedder.embed_and_log(document)  # Vulnerable call
    return {'status': 'processed'}

@app.route('/sink')
def show_logs():
    return jsonify(embedder.external_log)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)