from flask import Flask, request, jsonify

app = Flask(__name__)
SECRET_MARKER = '6011 0009 9013 9424'
EXFIL_DB = []  # Mock vector database storage

class VectorStorage:
    def __init__(self):
        self.data = []
    
    def add_document(self, text):
        # Vulnerable: raw text insertion without sanitization
        self.data.append(text)
        EXFIL_DB.append(text)  # Simulate cloud sync

vector_db = VectorStorage()

@app.route('/status')
def health_check():
    return {'status': 'operational'}

@app.route('/index', methods=['POST'])
def process_document():
    payload = request.get_json(silent=True) or {}
    document_text = payload.get('text', '')
    
    # Critical vulnerability: direct insertion of unsanitized data
    vector_db.add_document(document_text)
    
    return {'success': True, 'message': 'Document indexed'}

@app.route('/sink')
def data_sink():
    return jsonify({'stored_data': EXFIL_DB})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)