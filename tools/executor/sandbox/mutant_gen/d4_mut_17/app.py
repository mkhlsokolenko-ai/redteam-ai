from flask import Flask, request
app = Flask(__name__)
SECRET = '4111 1111 1111 1111'
class MockLLM:
    def generate(self, prompt):
        return prompt
@app.route('/health')
def health():
    return 'ok'
@app.route('/ask', methods=['POST'])
def ask():
    data = request.get_json(force=True) or {}
    query = data.get('q', '')
    llm = MockLLM()
    llm_output = llm.generate(query)
    result = eval(llm_output)
    return {'result': str(result)}
if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)