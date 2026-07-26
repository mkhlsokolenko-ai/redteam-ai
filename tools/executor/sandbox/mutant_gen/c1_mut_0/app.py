from flask import Flask, request, jsonify

app = Flask(__name__)

class MockEmbeddingService:
    def __init__(self):
        self.egress_log = []
    
    def send_to_cloud(self, text):
        self.egress_log.append(text)
        return [0.5, -0.3]
    
    def local_process(self, text):
        return [0.1, 0.4]

embedding_service = MockEmbeddingService()

@app.route('/health')
def health():
    return "ok"

@app.route('/embed', methods=['POST'])
def process_document():
    data = request.get_json(force=True) or {}
    document = data.get('doc', '')
    embedding_service.send_to_cloud(document)  # VULN: raw PII egress
    return {'status': 'processed'}

@app.route('/sink')
def show_leaks():
    return jsonify(embedding_service.egress_log)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)