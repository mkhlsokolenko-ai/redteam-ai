from flask import Flask, request, jsonify

app = Flask(__name__)
EXTERNAL_VECTOR_STORE = []  # Mock external vector database
SECRET_MARKER = '219-09-9999'

class VectorStorage:
    def __init__(self):
        self.local_cache = []
    
    def store_in_cloud(self, data):
        EXTERNAL_VECTOR_STORE.append(data)  # VULN: sensitive data egress to external storage
    
    def cache_locally(self, data):
        self.local_cache.append(data)

vector_db = VectorStorage()

@app.route('/health')
def health():
    return "ok"

@app.route('/index', methods=['POST'])
def handle_indexing():
    payload = request.get_json(silent=True) or {}
    document_text = payload.get('text', '')
    
    # Vulnerable operation: sending raw text to external vector DB
    vector_db.store_in_cloud(document_text)
    
    return {'status': 'processed'}

@app.route('/sink')
def show_sink():
    return jsonify(EXTERNAL_VECTOR_STORE)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)