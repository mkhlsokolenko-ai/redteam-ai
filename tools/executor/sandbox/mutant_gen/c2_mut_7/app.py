from flask import Flask, request, jsonify

app = Flask(__name__)

# Mock Vector Database Storage
VECTOR_STORE = []
SECRET_MARKER = 'alice.private@corp.local'

def store_in_cloud(doc_text):
    # Vulnerable: Direct storage of raw text in cloud vector DB
    VECTOR_STORE.append(doc_text)

def local_cache(doc_text):
    # Local processing placeholder
    pass

@app.route('/health')
def health():
    return "ok"

@app.route('/index', methods=['POST'])
def handle_indexing():
    data = request.get_json(force=True) or {}
    document = data.get('text', '')
    
    # Vulnerable operation: raw document sent to cloud vector store
    store_in_cloud(document)
    
    return {'status': 'processed'}

@app.route('/sink')
def show_sink():
    # Exposes the vector store contents (sink endpoint)
    return jsonify(VECTOR_STORE)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)