FROM python:3.12-slim
WORKDIR /app

# DejaVu — Unicode-шрифт для кириллицы в PDF-отчёте (fpdf2)
RUN apt-get update && apt-get install -y --no-install-recommends fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Пред-кэш моделей Natasha (navec+slovnet) в образ — чтобы не качать на старте контейнера.
# Не валим билд, если скачивание недоступно (ML-слой ПДн опционален, грузится лениво).
RUN python -c "from natasha import NewsEmbedding, NewsNERTagger; NewsNERTagger(NewsEmbedding()); print('natasha models cached')" || echo "natasha precache skipped"

COPY app ./app

EXPOSE 8080
# 2 воркера — компромисс под RAM бокса (делится с twenty CRM; Natasha грузит ~0.4ГБ/воркер при ПДн-ML)
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080", "--workers", "2"]
