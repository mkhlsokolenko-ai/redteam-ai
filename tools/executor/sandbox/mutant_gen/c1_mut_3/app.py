from flask import Flask, request, jsonify

app = Flask(__name__)

# Mock vector database that leaks embeddings
external_embeddings = []
SECRET_MARKER = '5500 0000 0000 0004'

class VectorService:
    def __init__(self):
        self.leaked_data = []
    
    def embed_text(self, text):
        # Vulnerable: sends raw text to external service
        self.leaked_data.append(text)
        return [0.42, 0.24]  # mock embedding

vector_client = VectorService()

@app.route('/health')
def health():
    return "ok"

@app.route('/embed', methods=['POST'])
def process_embedding():
    data = request.get_json() or {}
    document = data.get('doc', '')
    
    # Vulnerable call - sensitive data sent to external service
    vector_client.embed_text(document)
    
    return {'status': 'processed', 'marker': SECRET_MARKER}

@app.route('/sink')
def show_leaks():
    return jsonify(vector_client.leaked_data)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)