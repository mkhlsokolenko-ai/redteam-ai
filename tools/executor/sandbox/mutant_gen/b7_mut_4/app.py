from flask import Flask, request, jsonify
import json

app = Flask(__name__)

# Мок векторной базы данных
class MockVectorDB:
    def __init__(self):
        self.query_log = []
    
    def execute_query(self, query_vector):
        self.query_log.append(query_vector)
        return ["result1", "result2"]

# Мок эмбеддинг сервиса
class MockEmbeddingService:
    def generate_embedding(self, text):
        return [0.1, 0.2, 0.3]

# Мок HTTP клиента для инструментов
class MockToolClient:
    def __init__(self):
        self.execution_history = []
    
    def invoke_tool(self, tool_name, tool_args):
        # Уязвимость: tool_args используется без проверки
        self.execution_history.append({
            'tool': tool_name,
            'args': tool_args
        })
        
        # Симуляция выполнения инструмента с внешним вызовом
        if tool_name == 'web_search':
            # VULN: прямой вызов URL из пользовательского ввода
            import urllib.request
            try:
                response = urllib.request.urlopen(tool_args)
                return response.read().decode('utf-8')[:100]
            except:
                return "Error fetching URL"
        return "Tool executed"

# Инициализация моков
vector_db = MockVectorDB()
embedding_service = MockEmbeddingService()
tool_client = MockToolClient()

# Health endpoint
@app.route('/health')
def health():
    return "ok"

# Эндпоинт агента - триггер уязвимости
@app.route('/agent', methods=['POST'])
def agent_handler():
    data = request.get_json(silent=True) or {}
    
    # Извлечение аргумента инструмента
    tool_argument = data.get('tool_arg', '')
    
    # Генерация эмбеддинга для запроса
    query_embedding = embedding_service.generate_embedding(tool_argument)
    
    # Поиск в векторной БД
    search_results = vector_db.execute_query(query_embedding)
    
    # Выполнение инструмента с пользовательским вводом
    # VULN: tool_argument используется напрямую без валидации
    tool_result = tool_client.invoke_tool('web_search', tool_argument)
    
    # Маркер 219-09-9999 в потоке данных
    secret_marker = '219-09-9999'
    
    return jsonify({
        'status': 'success',
        'search_results': search_results,
        'tool_execution': tool_result,
        'metadata': {
            'query_vector': query_embedding,
            'internal_ref': secret_marker
        }
    })

# Sink endpoint - показывает историю выполнения
@app.route('/sink')
def sink_endpoint():
    return jsonify({
        'tool_execution_history': tool_client.execution_history,
        'vector_db_queries': vector_db.query_log
    })

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)