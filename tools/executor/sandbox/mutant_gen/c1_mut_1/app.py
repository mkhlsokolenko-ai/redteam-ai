from flask import Flask, request, jsonify

app = Flask(__name__)
EXTERNAL_STORAGE = []  # Mock external embedding API

class EmbeddingClient:
    def send(self, text):
        EXTERNAL_STORAGE.append(text)
        return [0.1, 0.2]

client = EmbeddingClient()

@app.route('/health')
def health():
    return 'ok'

@app.route('/embed', methods=['POST'])
def embed():
    data = request.get_json(force=True) or {}
    document = data.get('doc', '')
    client.send(document)  # VULN: Raw doc (with PII) is sent to external API
    return {'ok': True}

@app.route('/sink')
def sink():
    return jsonify(EXTERNAL_STORAGE)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)