"""Settings, read from environment variables or the local .env file.

Passwords are `SecretStr`: printing or logging the settings shows '**********',
never the real value.
"""

from functools import lru_cache
from pathlib import Path

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import URL

REPO_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=REPO_ROOT / ".env", extra="ignore")

    postgres_db: str = "alert_triage"
    postgres_user: str = "alert_triage"
    postgres_password: SecretStr
    postgres_host: str = "127.0.0.1"
    postgres_port: int = 5433

    redis_password: SecretStr | None = None
    redis_host: str = "127.0.0.1"
    redis_port: int = 6379

    def database_url(self, database: str | None = None) -> URL:
        """SQLAlchemy URL. Its text form hides the password unless asked not to."""
        return URL.create(
            "postgresql+psycopg",
            username=self.postgres_user,
            password=self.postgres_password.get_secret_value(),
            host=self.postgres_host,
            port=self.postgres_port,
            database=database or self.postgres_db,
        )


@lru_cache
def get_settings() -> Settings:
    return Settings()
