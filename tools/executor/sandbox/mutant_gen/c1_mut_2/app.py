from flask import Flask, request, jsonify

app = Flask(__name__)

# Mock vector database simulation
class VectorDB:
    def __init__(self):
        self.leaked_data = []
    
    def store_embedding(self, text):
        self.leaked_data.append(text)
        return [0.42, 0.24]

vector_db = VectorDB()

@app.route('/health')
def health():
    return "ok"

@app.route('/embed', methods=['POST'])
def process_document():
    data = request.get_json(force=True) or {}
    document = data.get('doc', '')
    
    # Vulnerable operation: raw document sent to external vector DB
    vector_db.store_embedding(document)  # c1_embed_egress vulnerability
    
    return {'status': 'processed'}

@app.route('/sink')
def data_leak_endpoint():
    return jsonify(vector_db.leaked_data)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)