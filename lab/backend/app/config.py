"""Application settings.

Settings are read from environment variables and from a `.env` file in the
working directory. Reading `.env` at startup is ordinary backend behaviour
and is one of the legitimate patterns the detection model must learn.
"""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql+psycopg://shop:shop@localhost:5432/shop"
    jwt_secret: str = "change-me"
    jwt_ttl_minutes: int = 60

    upload_dir: str = "/data/uploads"
    max_upload_bytes: int = 5 * 1024 * 1024

    # Public exchange-rate API: legitimate outbound (world) traffic.
    rates_api_url: str = "https://api.frankfurter.dev/v1/latest"
    rates_cache_seconds: int = 300

    worker_interval_seconds: int = 10
    upload_retention_hours: int = 24


@lru_cache
def get_settings() -> Settings:
    return Settings()
