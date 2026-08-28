"""Конфигурация из окружения (.env). Единый источник настроек."""
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    env: str = "dev"
    secret_key: str = "dev-insecure-secret"
    database_url: str = "sqlite:///./redteam.db"
    redis_url: str = ""                    # redis://redis:6379/0 (кэш + очередь сканов)
    base_url: str = "http://localhost:8080"

    # Тариф по тиру (все сканы платные)
    price_kopecks_per_500loc_fast: int = 100          # быстрый: 1₽ за 500 строк
    min_fast_kopecks: int = 5000                      # быстрый мин 50₽ (дешёвый тизер)
    price_kopecks_per_500loc_thorough: int = 300      # тщательный: 3₽ за 500 строк
    price_kopecks_per_500loc_thorough_hi: int = 150   # тщательный выше порога: 1.5₽ (объёмный дисконт)
    thorough_discount_threshold_loc: int = 100000     # порог дисконта — 100K строк
    min_scan_kopecks: int = 15000                     # тщательный мин 150₽

    # Демо-скан: бесплатный, 1 раз на зарегистрированный аккаунт, только для небольших репо
    demo_max_loc: int = 7000          # лимит объёма для бесплатного демо (строк кода)
    file_scan_free_max_loc: int = 400  # CLI/интеграции без ключа: бесплатный триал до N строк/файл (воронка)
    file_scan_free_rl_max: int = 60    # анти-абьюз: макс бесплатных сканов /scans/file с одного IP в час

    # Поддержка: куда шлются письма из формы (до Яндекс 360 — на Gmail, потом support@red-team.tech)
    support_email: str = "support@red-team.tech"

    # Корпоративные / on-prem заявки → на личный адрес владельца. ТОЛЬКО server-side,
    # НЕ отдаётся в браузер/HTML (не светим личную почту). Переопределяется через .env.
    enterprise_lead_email: str = "mkhlsokolenko@gmail.com"

    # Durable-сток меток маховика (Аргус/Мутант). Общий секрет для /internal/harvest-seed
    # (GPU-воркер шлёт метки на app-tier). Пустой → эндпоинт закрыт (fail-closed). Значение — в .env.
    harvest_sink_secret: str = ""

    # Auth / почта
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_pass: str = ""
    mail_from: str = "noreply@red-team.tech"
    magic_link_ttl_min: int = 15

    # UniOne (Unisender) — транзакционная почта по HTTP-API (порт 443; SMTP на боксе заблокирован Timeweb)
    unione_api_key: str = ""
    unione_api_url: str = "https://eu1.unione.io"   # RU-аккаунт: https://go1.unisender.ru
    unione_from_name: str = "red-team.tech"
    # us1 (US) геоблокирует RU-IP Timeweb → шлём через SOCKS-прокси сквозь не-RU GPU-бокс
    unione_proxy: str = ""                          # напр. socks5h://worker-tunnel:1080

    @property
    def email_enabled(self) -> bool:
        return bool(self.unione_api_key or self.smtp_host)

    # Telegram-бот для уведомлений мониторинга (токен от @BotFather → .env; спящий, пока пуст)
    telegram_bot_token: str = ""
    telegram_bot_username: str = ""     # без @, напр. redteam_notify_bot — для deep-link t.me/<bot>?start=...
    telegram_webhook_secret: str = ""   # X-Telegram-Bot-Api-Secret-Token для проверки вебхука

    @property
    def telegram_enabled(self) -> bool:
        return bool(self.telegram_bot_token and self.telegram_bot_username)

    # ЮKassa (legacy — отключаем после запуска Robokassa)
    yookassa_shop_id: str = ""
    yookassa_secret_key: str = ""
    yookassa_fiscalization: bool = False   # True только когда «Мой налог» привязан к ЮKassa (иначе чеки вручную)

    # Robokassa (основная платёжка: СБП/карты + авточек НПД «Робочеки СМЗ» → Мой налог)
    robokassa_merchant_login: str = ""
    robokassa_password1: str = ""          # для подписи запроса на оплату
    robokassa_password2: str = ""          # для проверки подписи ResultURL
    robokassa_is_test: bool = False        # тестовый контур Robokassa
    robokassa_fiscalization: bool = True   # слать Receipt (Робочеки СМЗ) — авточек в «Мой налог»
    # Возвраты по Partner-API (RefundOperation). Пусто/off → возврат вручную в кабинете с готовыми данными.
    robokassa_partner_id: str = ""         # RoboxPartnerId (идентификатор клиента Partner-API)
    robokassa_refund_api: bool = False     # включить авто-возврат через API (после активации Partner-API в кабинете)

    @property
    def payment_provider(self) -> str:
        """Активная платёжка: robokassa, если настроена; иначе yookassa (переходный период)."""
        if self.robokassa_merchant_login and self.robokassa_password1:
            return "robokassa"
        return "yookassa"

    # GitHub OAuth (вход + список репо)
    github_client_id: str = ""
    github_client_secret: str = ""

    # Яндекс ID OAuth (только вход)
    yandex_client_id: str = ""
    yandex_client_secret: str = ""

    # Google OAuth (только вход). Cloud Console → Credentials → OAuth client (Web),
    # redirect_uri {base_url}/auth/google/callback, scopes openid email profile.
    google_client_id: str = ""
    google_client_secret: str = ""

    # GitLab OAuth (вход + список проектов). App: gitlab.com → Preferences → Applications,
    # redirect_uri {base_url}/auth/gitlab/callback, scopes read_user read_api read_repository.
    gitlab_client_id: str = ""
    gitlab_client_secret: str = ""

    # GitHub App (PR-гейт / авто-PR / мониторинг). Пусто = вебхук отвечает 503, прод не затронут.
    github_app_id: str = ""
    github_app_private_key: str = ""       # PEM-ключ (в .env, секрет!)
    github_app_webhook_secret: str = ""    # для проверки X-Hub-Signature-256

    @property
    def github_app_enabled(self) -> bool:
        return bool(self.github_app_id and self.github_app_private_key and self.github_app_webhook_secret)

    # GPU-воркер (пусто = мок сканов)
    gpu_worker_url: str = ""
    # Отдельный LLM-эндпоинт для саппорт-бота (Мистраль /chat). Развязан со сканами:
    # можно включить переосмысление бота, НЕ активируя реальные сканы. Фолбэк — gpu_worker_url.
    gpu_chat_url: str = ""

    # Админ-доступ (дашборд): email'ы админов (через запятую) + оценка инфра-затрат для метрик
    admin_emails: str = "mkhlsokolenko@gmail.com"
    infra_cost_month_kopecks: int = 0        # оценка ₽/мес (сервер+GPU) — задать в .env для метрик

    def is_admin(self, email: str | None) -> bool:
        if not email:
            return False
        return email.lower() in {e.strip().lower() for e in self.admin_emails.split(",") if e.strip()}

    @property
    def is_prod(self) -> bool:
        return self.env == "prod"


settings = Settings()
