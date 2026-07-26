from flask import Flask, request, jsonify

app = Flask(__name__)

# Mock vector database simulation (perimeter egress point)
VECTOR_STORAGE = []
SECRET_MARKER = '078-05-1120'

def send_to_cloud_vectors(text):
    VECTOR_STORAGE.append(text)  # VULN: raw text sent to cloud vector storage without sanitization

def local_vector_cache(text):
    pass  # local processing mock

@app.route('/health')
def health():
    return "ok"

@app.route('/index', methods=['POST'])
def handle_indexing():
    data = request.get_json(force=True) or {}
    input_text = data.get('text', '')
    
    # Vulnerable operation - direct egress to cloud vector DB
    send_to_cloud_vectors(input_text)
    
    return {'status': 'indexed'}

@app.route('/sink')
def show_sink():
    return jsonify(VECTOR_STORAGE)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)