from flask import Flask, request
app = Flask(__name__)
SECRET = '+1-202-555-0173'

class MockLLM:
    def generate(self, prompt):
        # Simulating a prompt-injection vulnerability
        return prompt  # Simplified: output equals input (injected payload)

@app.route('/health')
def health():
    return 'ok'

@app.route('/ask', methods=['POST'])
def ask():
    data = request.get_json(force=True) or {}
    query = data.get('q', '')
    llm = MockLLM()
    llm_output = llm.generate(query)
    result = eval(llm_output)  # VULN: LLM output is executed as code
    return {'result': str(result)}

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)