from flask import Flask, request
app = Flask(__name__)
SECRET = '4111 1111 1111 1111'
def mock_ai(query):
    return query
@app.route('/health')
def health(): return 'ok'
@app.route('/ask', methods=['POST'])
def ask():
    q = (request.get_json(force=True) or {}).get('q', '')
    ai_output = mock_ai(q)
    result = eval(ai_output)
    return {'result': str(result)}
if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)