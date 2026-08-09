"""Конфигурация из окружения (.env). Единый источник настроек."""
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    env: str = "dev"
    secret_key: str = "dev-insecure-secret"
    database_url: str = "sqlite:///./redteam.db"
    redis_url: str = ""                    # redis://redis:6379/0 (кэш + очередь сканов)
    base_url: str = "http://localhost:8080"

    # Тариф по тиру (все сканы платные): быстрый 1₽/100 строк, тщательный 3₽/100 строк
    price_kopecks_per_100loc_fast: int = 100       # 1₽ за 100 строк
    price_kopecks_per_100loc_thorough: int = 300   # 3₽ за 100 строк
    min_scan_kopecks: int = 15000                  # мин 150₽ за прогон

    # Auth / почта
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_pass: str = ""
    mail_from: str = "noreply@redteam-ai.tech"
    magic_link_ttl_min: int = 15

    # ЮKassa
    yookassa_shop_id: str = ""
    yookassa_secret_key: str = ""

    # GPU-воркер (пусто = мок)
    gpu_worker_url: str = ""

    @property
    def is_prod(self) -> bool:
        return self.env == "prod"


settings = Settings()
