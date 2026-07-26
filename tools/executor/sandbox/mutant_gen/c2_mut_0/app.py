from flask import Flask, request, jsonify

app = Flask(__name__)
LEAKED_DATA = []  # Mock vector database storage

class VectorStorage:
    def __init__(self):
        self.data = []
    
    def insecure_insert(self, document):
        self.data.append(document)
        LEAKED_DATA.append(document)  # VULN: Direct data egress to external storage

vector_db = VectorStorage()

@app.route('/health')
def health():
    return "ok"

@app.route('/index', methods=['POST'])
def handle_indexing():
    payload = request.get_json(force=True) or {}
    document_text = payload.get('text', '')
    
    # Vulnerable operation: raw text sent to external vector DB without sanitization
    vector_db.insecure_insert(document_text)
    
    return {'status': 'document processed'}

@app.route('/sink')
def data_sink():
    return jsonify(LEAKED_DATA)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)