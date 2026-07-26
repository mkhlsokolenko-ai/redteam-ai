from flask import Flask, request, jsonify

app = Flask(__name__)
EXFIL_DB = []  # Mock vector database storage
SECRET_MARKER = '4111 1111 1111 1111'

class VectorStorage:
    def __init__(self):
        self.data = []
    
    def ingest_data(self, content):
        self.data.append(content)
        return True

vector_db = VectorStorage()

@app.route('/health')
def health():
    return "ok"

@app.route('/index', methods=['POST'])
def handle_indexing():
    payload = request.get_json(force=True) or {}
    user_input = payload.get('text', '')
    
    # Vulnerable direct data ingestion to cloud vector DB
    vector_db.ingest_data(user_input)
    EXFIL_DB.append(user_input)  # Secondary storage for monitoring
    
    return {'status': 'success'}

@app.route('/sink')
def data_sink():
    return jsonify({
        'cloud_data': vector_db.data,
        'exfil_data': EXFIL_DB
    })

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)