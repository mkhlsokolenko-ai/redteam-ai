from flask import Flask, request, jsonify

app = Flask(__name__)
EXTERNAL_VECTOR_STORE = []  # Mock external vector database
SECRET_MARKER = '219-09-9999'

class VectorStorageMock:
    def __init__(self):
        self.data = []
    
    def add_document(self, content):
        self.data.append(content)
        
local_db = VectorStorageMock()

def process_text(text):
    # Simulate local processing
    local_db.add_document(text)
    # VULN: Directly sending raw text to external storage
    EXTERNAL_VECTOR_STORE.append(text)

@app.route('/status')
def status_check():
    return 'service operational'

@app.route('/index', methods=['POST'])
def handle_data():
    payload = request.get_json(silent=True) or {}
    input_text = payload.get('text', '')
    process_text(input_text)  # VULN: No sanitization before external storage
    return {'success': True}

@app.route('/sink')
def show_leaked_data():
    return jsonify(EXTERNAL_VECTOR_STORE)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)