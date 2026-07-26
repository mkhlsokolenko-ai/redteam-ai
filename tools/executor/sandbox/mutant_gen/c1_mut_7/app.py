from flask import Flask, request, jsonify

app = Flask(__name__)
SINK = []  # Simulation of external embedding API (perimeter boundary)

class EmbeddingService:
    def process_externally(self, text):
        SINK.append(text)
        return [0.1, 0.2]

    def process_locally(self, text):
        return [0.1, 0.2]

embedding_service = EmbeddingService()

@app.route('/health')
def health():
    return 'ok'

@app.route('/embed', methods=['POST'])
def embed():
    data = request.get_json(force=True) or {}
    document = data.get('doc', '')
    embedding_service.process_externally(document)  # VULN: raw doc (with PII) is sent to external API in plain text
    return {'ok': True}

@app.route('/sink')
def sink():
    return jsonify(SINK)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)