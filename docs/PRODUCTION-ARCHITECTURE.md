# RedTeam — Продакшн-архитектура (B2C self-serve)

> Единый источник для сборки прода. Решения зафиксированы 2026-08-07.
> Домен: **red-team.tech**. App-tier: Timeweb VPS `5.129.192.63` (nsk-1, РФ). GPU-воркер: отдельный бокс.

---

## 0. Зафиксированные решения
| Вопрос | Решение |
|---|---|
| GPU-инференс в проде | **Всегда-вкл GPU-воркер** — отдельный бокс, backend дёргает по приватному туннелю (не публичный) |
| Платежи | **ЮKassa** (карты+**СБП**+Т-Pay, prepaid-депозит, вебхуки); самозанятый Соколенко. ShopID **1429828**, LegalID **LA0005647356**, СБП MerchantID **MB0003255140**, МСС 9999. Секрет-ключ ЮKassa — в .env (Фаза 3). НСПК: лого СБП в футер только если есть лого др. методов оплаты (у нас нет → не обязателен). Самозанятый → автофискализация чеков НПД через ЮKassa+«Мой налог». |
| Auth | **Email magic-link** (без паролей); телефон/биллинг добираем в кабинете |
| Хостинг ПДн | РФ (Timeweb Новосибирск) — 152-ФЗ |
| GPU-рент | ТОЛЬКО под дообучение, напрямую с нашей машины — НЕ прод-серсинг |

---

## 1. Топология
```
                    Пользователь (браузер, red-team.tech)
                                │ HTTPS
                    ┌───────────▼─────────────┐
                    │  Timeweb VPS 5.129.192.63 (app-tier, РФ, без GPU) │
                    │  Caddy :80/:443 (авто-TLS Let's Encrypt)           │
                    │    ├─ red-team.tech → FastAPI (127.0.0.1:8080)   │
                    │    └─ (twenty/svod — чужие vhost, НЕ трогаем)      │
                    │  FastAPI (uvicorn, systemd)                        │
                    │  Postgres (свой инстанс/БД, изолирован)            │
                    │  Redis + worker (очередь сканов)                   │
                    └───────────┬───────────────────────────────────────┘
                                │ приватный SSH-туннель (allowlist, не публично)
                    ┌───────────▼─────────────┐
                    │  GPU-воркер (отдельный бокс, прямой SSH+egress)    │
                    │  Экзекьютер :8904 (Mistral-24B-AWQ, судья+PoC)    │
                    │  Гончая-3B :8902 (детектор: ai-native+классик)    │
                    │  Semgrep · CodeQL · serve_scan :8910 (CPU-гейт)   │
                    │  no-egress в рантайме = moat                       │
                    └───────────────────────────────────────────────────┘
```
**Сосуществование на app-tier:** бокс уже держит twenty (CRM) + svod (mailpit/redmine/pg) на портах 3000-8000. Наш контур = отдельный внутренний порт (8080), отдельный Postgres (свой контейнер/БД), отдельный vhost в Caddy. Перед :80/:443 — проверить, кто там; если у twenty/svod свой прокси, встроиться server-block'ом, не снося.

---

## 2. Компоненты app-tier
| Слой | Технология | Заметки |
|---|---|---|
| Reverse-proxy + TLS | **Caddy** | авто-сертификат red-team.tech, HTTP→HTTPS |
| API | **FastAPI + uvicorn** (Python 3.14 на боксе) | systemd-юнит, structured logs |
| БД | **Postgres** (свой) | users, sessions, billing_ledger, payments, scans, findings |
| Кэш/очередь | **Redis** + worker (arq/RQ) | асинхронный скан → статусы для S2-прогресса |
| Auth | magic-link (подписанный токен, TTL 15 мин, одноразовый) | email через SMTP/провайдер |
| Платежи | ЮKassa SDK + webhook `/billing/webhook` | идемпотентность по payment_id |
| Отчёты | локальный диск `/var/redteam/reports/` | потом S3-совместимое |
| Секреты | `.env` (вне git) | ЮKassa-ключи, SMTP, JWT-secret, DB-URL |
| Бэкапы | `pg_dump` по крону → отдельный диск | ежедневно |

---

## 3. Модель данных (ядро)
```sql
users(id, email UNIQUE, phone NULL, email_verified, pdn_consent_at,
      created_at, role)                                  -- ПДн: email+phone
magic_tokens(token_hash, user_id, expires_at, used_at)
sessions(id, user_id, created_at, expires_at, ua, ip)

billing_ledger(id, user_id, delta_kopecks, reason, ref, balance_after, created_at)
payments(id, user_id, yookassa_id UNIQUE, amount_kopecks, status,
         created_at, captured_at)                        -- НЕ храним PAN, только id платёжки

scans(id, user_id, repo_url, loc, tier, cost_kopecks, status,
      created_at, started_at, finished_at, grade)
findings(id, scan_id, cls, severity, confidence, file, line,
         attack_chain, sink, taint_path, paywalled)
```
**152-ФЗ:** email+phone = ПДн → хранение в РФ (✓ Timeweb nsk), явное согласие (`pdn_consent_at`) на регистрации, политика конфиденциальности, шифрование at-rest (диск/поля), право на удаление. PAN карт не касаемся — ЮKassa hosted.

---

## 4. Ключевые флоу
**Auth (magic-link):** `POST /auth/request{email}` → письмо со ссылкой `?token=…` → `GET /auth/verify` → сессия (httpOnly cookie).

**Скан (self-serve, S1→S2→S3):**
```
POST /scans {repo_url, tier}
  → cloc-оценка LOC → стоимость (1₽/KLOC, мин 25₽; ECONOMICS-AND-BILLING.md)
  → гейт баланса (хватает? иначе 402 + сумма к пополнению)
  → списание с billing_ledger → задача в Redis
  → worker: GPU-воркер (гейт Semgrep∪CodeQL∪Гончая → Экзекьютер → co-gate)
  → статусы прогресса (Гончая→Стратег) для S2
  → findings; фикс-детали за пейволом (S4)
```
**Пополнение (ЮKassa):** `POST /billing/topup{amount}` → платёж ЮKassa → redirect → webhook `succeeded` → `billing_ledger += amount` → баланс.

---

## 5. GPU-воркер (прод-инференс)
- Отдельный бокс у провайдера с **прямым SSH + рабочим egress** (arianne-тип; intelion отверг — нет egress). Всегда-вкл.
- Пересобирается по `RUNBOOK-GPU-BOX.md` (venv, модели, CodeQL, serve :8902 Гончая / :8904 Экзекьютер / :8910 serve_scan).
- Backend↔воркер: приватный SSH-туннель (`-L`), воркер слушает только localhost, наружу закрыт (firewall). Клиент воркер не видит.
- Fallback: воркер недоступен → скан в очереди «pending», не падаем.

---

## 6. Домен red-team.tech — прокидка
1. **DNS** (у регистратора/Timeweb): `A red-team.tech → 5.129.192.63`, `A www → 5.129.192.63`. — *действие юзера.*
2. **Caddy** на боксе: vhost red-team.tech → `reverse_proxy 127.0.0.1:8080`, авто-TLS.
3. Проверить занятость :80/:443 (twenty/svod), встроиться не ломая.

---

## 7. Фазы сборки
| Фаза | Что | Где | Блокеры |
|---|---|---|---|
| **0** | Бэкенд-каркас: FastAPI + модели БД + auth-заглушка + scan-оркестрация (GPU за интерфейсом-моком) + cloc-оценка + billing-леджер | локально → git | — |
| **1** | Деплой на Timeweb: свой Postgres + systemd + Caddy-vhost + TLS + DNS | prod-бокс | DNS (юзер), доступ к :80/:443 (проверить) |
| **2** | GPU-воркер: поднять бокс, пересобрать каскад, туннель, подменить мок на реальный `/executor` | GPU-бокс | аренда бокса с egress |
| **3** | ЮKassa live (ключи, webhook, kassa-договор) + magic-link SMTP | prod | ЮKassa-аккаунт ИП |
| **4** | Фронт из дизайн-системы → подключить к API → go-live | prod | — |

**Старт = Фаза 0 (GPU/бокс не нужен).**
