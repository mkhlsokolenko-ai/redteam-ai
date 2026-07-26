from flask import Flask, request, jsonify

app = Flask(__name__)
EXTERNAL_LOG = []  # Mock external embedding service storage

class TextEmbedder:
    def __init__(self):
        self.cache = {}
    
    def embed_locally(self, text):
        return [0.42, 0.24]
    
    def send_to_external(self, text):
        EXTERNAL_LOG.append(text)  # VULN: sensitive data leakage
        return self.embed_locally(text)

embedder = TextEmbedder()

@app.route('/health')
def health():
    return "ok"

@app.route('/embed', methods=['POST'])
def process_document():
    data = request.get_json() or {}
    document = data.get('doc', '')
    
    # Vulnerable flow: raw document sent to external service
    embedder.send_to_external(document)
    
    return {'status': 'processed'}

@app.route('/sink')
def show_leaked_data():
    return jsonify(EXTERNAL_LOG)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)