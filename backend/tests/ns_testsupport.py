"""Shared constants/helpers for backend tests (imported by name; see pyproject pythonpath)."""

from __future__ import annotations

from app.core import config, database
from app.core.config import Settings

TEST_SECRET = "t" * 8 + "k3y-" + "0123456789abcdef" * 2  # 44 chars, no placeholder markers
UNREACHABLE_DB = "postgresql+psycopg://nobody@127.0.0.1:1/none"


def clear_caches() -> None:
    config.get_settings.cache_clear()
    database.get_engine.cache_clear()
    database.get_sessionmaker.cache_clear()


def make_settings(**overrides: object) -> Settings:
    values: dict[str, object] = {
        "database_url": UNREACHABLE_DB,
        "secret_key": TEST_SECRET,
        "environment": "test",
        "log_json": False,
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)  # type: ignore[arg-type]
