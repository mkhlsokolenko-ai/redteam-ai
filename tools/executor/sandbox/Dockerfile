# Песочница для синтетик тест-апов C5 (E1). Минимальный Flask-рантайм.
# Defense-in-depth задаётся на запуске (docker run): без сети наружу, лимиты, эфемерность.
FROM python:3.11-slim
WORKDIR /app
RUN pip install --no-cache-dir flask==3.0.3
COPY app.py /app/app.py
EXPOSE 8000
CMD ["python", "app.py"]
