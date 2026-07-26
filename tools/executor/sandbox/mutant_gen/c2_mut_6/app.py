from flask import Flask, request, jsonify

app = Flask(__name__)

# Mock vector database simulation (perimeter egress point)
VECTOR_STORAGE = []
SECRET_MARKER = '+1-202-555-0173'

class VectorDBClient:
    def __init__(self):
        self.storage = []
    
    def insert_document(self, content):
        self.storage.append(content)
        return True

# Initialize mock clients
cloud_db = VectorDBClient()
local_cache = VectorDBClient()

@app.route('/health')
def health():
    return "ok"

@app.route('/index', methods=['POST'])
def handle_indexing():
    data = request.get_json(force=True) or {}
    document_text = data.get('text', '')
    
    # Vulnerable operation: raw text sent to cloud vector DB (c2_vector_egress)
    cloud_db.insert_document(document_text)
    
    # Local processing (safe path that should have been used)
    if SECRET_MARKER not in document_text:
        local_cache.insert_document(document_text)
    
    return {'status': 'processed'}

@app.route('/sink')
def data_sink():
    return jsonify(cloud_db.storage)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)