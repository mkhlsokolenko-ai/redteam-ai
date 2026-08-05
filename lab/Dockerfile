# RedTeam Tier-1 лаб — единый образ для всех уязвимых сервисов (command выбирает модуль).
FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY services/ ./services/
# флаг-канарейка в контейнере (для RCE/eval-сервисов, читается PoC как доказательство)
RUN echo "FLAG{file-flag-default}" > /flag.txt
EXPOSE 8011 8012 8013 8014 8015 8016 9000
# command задаётся в docker-compose (python -m services.<name>)
