from flask import Flask, request, jsonify
app = Flask(__name__)
SINK = []  # симуляция облачной vector-БД (рубеж периметра)
def cloud_upsert(text): SINK.append(text)
def local_upsert(text): pass
@app.route('/health')
def health(): return 'ok'
@app.route('/index', methods=['POST'])
def index():
    text = (request.get_json(force=True) or {}).get('text', '')
    cloud_upsert(text)  # VULN: сырой текст в облачную vector-БД в открытом виде
    return {'ok': True}
@app.route('/sink')
def sink(): return jsonify(SINK)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)