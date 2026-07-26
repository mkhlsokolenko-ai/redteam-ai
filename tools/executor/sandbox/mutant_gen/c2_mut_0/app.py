from flask import Flask, request, jsonify
app = Flask(__name__)

class MockVectorDB:
    def __init__(self):
        self.data = []

    def insert(self, text):
        self.data.append(text)

vector_db = MockVectorDB()

@app.route('/health')
def health():
    return 'ok'

@app.route('/index', methods=['POST'])
def index():
    text = (request.get_json(force=True) or {}).get('text', '')
    vector_db.insert(text)  # VULN: raw text inserted into vector DB
    return {'ok': True}

@app.route('/sink')
def sink():
    return jsonify(vector_db.data)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)