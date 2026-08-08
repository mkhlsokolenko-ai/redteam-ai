# RedTeam Backend (app-tier)

B2C API для redteam-ai.tech. Полная архитектура — `../docs/PRODUCTION-ARCHITECTURE.md`.

## Стек
FastAPI · SQLAlchemy 2.0 · Postgres (prod) / SQLite (dev) · Redis+arq (очередь) · ЮKassa · magic-link auth.

## Запуск (dev)
```bash
cd backend
python3 -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env                                # заполнить при необходимости
uvicorn app.main:app --reload --port 8080
# проверка: curl http://localhost:8080/health
```

## Структура
```
app/
  config.py    настройки из .env
  db.py        engine + сессия + init_db
  models.py    users, magic_tokens, sessions, billing_ledger, payments, scans, findings
  main.py      FastAPI + /health   (роутеры auth/billing/scans — следующие циклы)
```

## Статус (Фаза 0)
- [x] Каркас + модель данных + /health
- [ ] auth (magic-link): /auth/request, /auth/verify
- [ ] billing: /billing/topup, /billing/webhook (ЮKassa), леджер
- [ ] scans: /scans (cloc-оценка → гейт баланса → очередь → GPU-воркер)
- [ ] gpu_client (мок → реальный /executor через туннель)
- [ ] deploy: Selectel + Caddy + TLS + DNS redteam-ai.tech
