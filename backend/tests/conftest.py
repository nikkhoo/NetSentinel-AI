"""Shared fixtures.

DB-backed tests need a real PostgreSQL server: set TEST_DATABASE_URL to a URL with rights to
CREATE DATABASE (e.g. `scripts/dev_postgres.sh url`). Without it those tests are SKIPPED, never passed.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator

import pytest
from alembic import command
from app.core.migrations import alembic_config
from app.main import create_app
from fastapi import FastAPI
from fastapi.testclient import TestClient
from ns_testsupport import TEST_SECRET, UNREACHABLE_DB, clear_caches, make_settings
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.orm import Session


@pytest.fixture
def point_app_at(monkeypatch: pytest.MonkeyPatch) -> Iterator[object]:
    """Return a function that points the process-wide settings/engine at a database URL."""

    def _point(url: str) -> None:
        monkeypatch.setenv("DATABASE_URL", url)
        monkeypatch.setenv("SECRET_KEY", TEST_SECRET)
        monkeypatch.setenv("ENVIRONMENT", "test")
        clear_caches()

    yield _point
    clear_caches()


@pytest.fixture
def app(point_app_at) -> FastAPI:  # type: ignore[no-untyped-def]
    point_app_at(UNREACHABLE_DB)
    return create_app(make_settings())


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


@pytest.fixture(scope="session")
def pg_admin_url() -> str:
    url = os.environ.get("TEST_DATABASE_URL")
    if not url:
        pytest.skip("TEST_DATABASE_URL not set: no PostgreSQL available for DB tests")
    return url


@pytest.fixture
def pg_database(pg_admin_url: str) -> Iterator[str]:
    """A fresh, empty database per test; dropped afterwards."""
    name = f"ns_test_{uuid.uuid4().hex[:12]}"
    admin = create_engine(pg_admin_url, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{name}"'))
    url = pg_admin_url.rsplit("/", 1)[0] + "/" + name
    try:
        yield url
    finally:
        with admin.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


@pytest.fixture
def migrated_engine(pg_database: str, point_app_at) -> Iterator[Engine]:  # type: ignore[no-untyped-def]
    """An engine on a fresh database upgraded to head (the real migrations, no create_all)."""
    point_app_at(pg_database)
    command.upgrade(alembic_config(), "head")
    engine = create_engine(pg_database, pool_size=10)
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture
def db_session(migrated_engine: Engine) -> Iterator[Session]:
    """A session whose work is rolled back at the end of the test."""
    with Session(migrated_engine, expire_on_commit=False) as session:
        try:
            yield session
        finally:
            session.rollback()
