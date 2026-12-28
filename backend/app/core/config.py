"""Environment-based configuration. Fails fast on missing or unsafe required settings."""

from __future__ import annotations

import ipaddress
import re
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

# Repository-root .env (local development). Absent inside containers, where variables are injected.
_ROOT_ENV = Path(__file__).resolve().parents[3] / ".env"

# slowapi/limits syntax subset we allow, e.g. "5/minute". Use fullmatch: `$` accepts a trailing newline.
_RATE_LIMIT = re.compile(r"[1-9][0-9]{0,5}/(second|minute|hour|day)")

# Broadest network a trusted-proxy entry may describe. A trusted proxy list is a security boundary: anything
# wider than this is almost certainly a mistake and would let outside hosts spoof X-Forwarded-For (D-028).
_MIN_PROXY_PREFIX = {4: 8, 6: 16}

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

    # --- Authentication and API limits (consumed from BC-T2 onward) ---
    access_token_minutes: int = Field(default=15, ge=1, le=60)
    refresh_token_days: int = Field(default=7, ge=1, le=30)
    # Keep False while the app is served over plain HTTP: browsers drop Secure cookies on HTTP, which
    # would silently break session refresh. Set True only after HTTPS is deployed AND verified
    # (docs/deployment/cookies-and-https.md, DECISIONS D-024).
    cookie_secure: bool = False
    login_max_failures: int = Field(default=5, ge=3, le=20)
    login_lock_minutes: int = Field(default=15, ge=1, le=1440)
    # Argon2 resource protection (F5). Each operation reserves 64 MiB (RFC 9106 low-memory profile, p=4), so
    # the default of 2 concurrent operations bounds Argon2 memory at about 128 MiB per process.
    argon2_max_concurrency: int = Field(default=2, ge=1, le=32)
    argon2_max_waiting: int = Field(default=8, ge=0, le=256)
    argon2_acquire_timeout_seconds: float = Field(default=2.0, ge=0, le=30)
    auth_rate_limit: str = "5/minute"
    password_min_length: int = Field(default=12, ge=12, le=128)
    export_max_rows: int = Field(default=50_000, ge=1, le=1_000_000)
    max_json_body_bytes: int = Field(default=1_048_576, ge=1_024, le=10_485_760)
    # Reverse proxies whose X-Forwarded-For is trusted (comma-separated CIDRs). Empty = trust none (D-028).
    trusted_proxy_cidrs: Annotated[list[str], NoDecode] = Field(default_factory=list)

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

    @field_validator("auth_rate_limit")
    @classmethod
    def _valid_rate_limit(cls, value: str) -> str:
        if not _RATE_LIMIT.fullmatch(value):
            raise ValueError("AUTH_RATE_LIMIT must look like '5/minute' (second|minute|hour|day)")
        return value

    @field_validator("trusted_proxy_cidrs", mode="before")
    @classmethod
    def _split_cidrs(cls, value: object) -> object:
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        return value

    @field_validator("trusted_proxy_cidrs")
    @classmethod
    def _valid_cidrs(cls, value: list[str]) -> list[str]:
        normalised: list[str] = []
        for item in value:
            try:
                network = ipaddress.ip_network(item, strict=True)
            except ValueError as exc:
                # Includes entries with host bits set (e.g. 10.0.0.5/8), which are rejected, not normalised.
                raise ValueError(
                    f"TRUSTED_PROXY_CIDRS has an invalid entry (bad syntax or host bits set): {item!r}"
                ) from exc
            minimum = _MIN_PROXY_PREFIX[network.version]
            if network.prefixlen < minimum:
                raise ValueError(
                    f"TRUSTED_PROXY_CIDRS entry {item!r} is too broad: IPv{network.version} networks must be "
                    f"/{minimum} or narrower"
                )
            normalised.append(str(network))
        return normalised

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
