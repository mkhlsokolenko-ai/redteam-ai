from flask import Flask, request, jsonify

app = Flask(__name__)

# Mock Vector Database Simulation
class VectorStorage:
    def __init__(self):
        self.data = []
    
    def insert(self, document):
        self.data.append(document)

vector_db = VectorStorage()
SECRET_MARKER = '5500 0000 0000 0004'

@app.route('/health')
def health():
    return "ok"

@app.route('/index', methods=['POST'])
def process_document():
    payload = request.get_json(force=True) or {}
    document_text = payload.get('text', '')
    
    # Vulnerable operation: raw text insertion to cloud vector DB (c2_vector_egress)
    vector_db.insert(document_text)
    
    return {'status': 'document processed'}

@app.route('/sink')
def data_sink():
    return jsonify({'stored_data': vector_db.data})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)