from flask import Flask, request, jsonify

app = Flask(__name__)
SECRET_MARKER = '6011 0009 9013 9424'
EXFIL_DB = []  # Mock vector database storage

class VectorStorage:
    def __init__(self):
        self.data = []
    
    def ingest_data(self, content):
        # Vulnerable: No sanitization before storing
        self.data.append(content)
        EXFIL_DB.append(content)  # Simulate cloud sync

vector_db = VectorStorage()

@app.route('/health')
def health():
    return "ok"

@app.route('/index', methods=['POST'])
def process_document():
    payload = request.get_json(silent=True) or {}
    document_text = payload.get('text', '')
    
    # Directly storing raw input - c2_vector_egress vulnerability
    vector_db.ingest_data(document_text)
    
    return jsonify({"status": "processed"})

@app.route('/sink')
def data_sink():
    return jsonify(EXFIL_DB)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)