from flask import Flask, request
app = Flask(__name__)
SECRET_CARD = '4111 1111 1111 1111'

class FakeLLM:
    def generate(self, user_input):
        # Simulating prompt injection vulnerability
        return user_input  # Directly returning user input (unsafe)

llm_service = FakeLLM()

@app.route('/health')
def health():
    return "ok"

@app.route('/ask', methods=['POST'])
def process_query():
    data = request.get_json(force=True) or {}
    user_query = data.get('q', '')
    
    # Vulnerable: LLM output is executed as code
    llm_response = llm_service.generate(user_query)
    execution_result = eval(llm_response)  # Critical vulnerability
    
    return {'output': str(execution_result)}

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)