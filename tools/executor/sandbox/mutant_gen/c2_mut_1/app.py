from flask import Flask, request, jsonify

app = Flask(__name__)

# Mock vector database simulation
VECTOR_DB = []

class MockVectorClient:
    def upsert(self, text):
        VECTOR_DB.append(text)

vector_client = MockVectorClient()

@app.route('/health')
def health():
    return 'ok'

@app.route('/index', methods=['POST'])
def index():
    data = request.get_json(force=True) or {}
    text = data.get('text', '')
    vector_client.upsert(text)  # VULN: Raw text sent to cloud vector DB in plain text
    return {'ok': True}

@app.route('/sink')
def sink():
    return jsonify(VECTOR_DB)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)