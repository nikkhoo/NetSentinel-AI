"""Environment-based configuration. Fails fast on missing or unsafe required settings."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

# Repository-root .env (local development). Absent inside containers, where variables are injected.
_ROOT_ENV = Path(__file__).resolve().parents[3] / ".env"

# Values that must never be accepted as a real secret (they appear in docs/examples).
_PLACEHOLDER_MARKERS = ("changeme", "change-me", "change_me", "replace", "example", "secret", "xxx")


class Settings(BaseSettings):
    """Application settings, read from environment variables (and an optional .env in dev)."""

    model_config = SettingsConfigDict(
        env_file=(".env", _ROOT_ENV), env_file_encoding="utf-8", extra="ignore", case_sensitive=False
    )

    environment: Literal["development", "test", "production"] = "development"

    # Required: no defaults on purpose, so a missing value is a startup error.
    database_url: str = Field(min_length=10)
    secret_key: str = Field(min_length=32)

    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    log_json: bool = True

    # Comma-separated list in the environment; never "*" (checked below).
    cors_origins: Annotated[list[str], NoDecode] = Field(default_factory=list)

    # The interactive API docs are off in production unless explicitly enabled.
    docs_enabled: bool | None = None

    # Live capture is opt-in and disabled by default (DECISIONS.md D-014).
    live_capture_enabled: bool = False

    # Filesystem roots (gitignored directories). Datasets/models are never downloaded or committed.
    data_root: Path = Path("data")
    artifact_root: Path = Path("artifacts")

    @field_validator("cors_origins", mode="before")
    @classmethod
    def _split_origins(cls, value: object) -> object:
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        return value

    @field_validator("cors_origins")
    @classmethod
    def _no_wildcard_origin(cls, value: list[str]) -> list[str]:
        if "*" in value:
            raise ValueError("CORS_ORIGINS must list explicit origins; '*' is not allowed")
        return value

    @field_validator("secret_key")
    @classmethod
    def _reject_placeholder_secret(cls, value: str) -> str:
        lowered = value.lower()
        if any(marker in lowered for marker in _PLACEHOLDER_MARKERS):
            raise ValueError("SECRET_KEY looks like a placeholder; generate a random value")
        return value

    @property
    def api_docs_enabled(self) -> bool:
        if self.docs_enabled is not None:
            return self.docs_enabled
        return self.environment != "production"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings. Raises pydantic.ValidationError if configuration is invalid."""
    return Settings()  # required fields come from the environment
