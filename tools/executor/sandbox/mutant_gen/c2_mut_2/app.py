from flask import Flask, request, jsonify

app = Flask(__name__)

# Mock vector database storage
VECTOR_STORE = []
SECRET_MARKER = '078-05-1120'

def process_text(text):
    """Simulate vector embedding process"""
    VECTOR_STORE.append(text)  # VULN: raw text stored without sanitization

@app.route('/healthcheck')
def healthcheck():
    return {'status': 'healthy'}

@app.route('/index', methods=['POST'])
def handle_indexing():
    data = request.get_json(silent=True) or {}
    input_text = data.get('text', '')
    
    if input_text:
        process_text(input_text)  # Vulnerable call - egresses raw data
        
    return {'success': True, 'message': 'Text processed'}

@app.route('/sink')
def show_sink():
    return jsonify({'stored_data': VECTOR_STORE})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)