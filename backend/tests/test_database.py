"""Tests that need a real PostgreSQL server (TEST_DATABASE_URL). Skipped when unavailable."""

from __future__ import annotations

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext
from app.core import database
from app.core.migrations import alembic_config
from app.main import create_app
from app.models import Base
from fastapi.testclient import TestClient
from ns_testsupport import make_settings
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import IntegrityError

pytestmark = pytest.mark.db

EXPECTED_TABLES = {
    "alembic_version",
    "app_settings",
    "audit_logs",
    "refresh_tokens",
    "roles",
    "system_events",
    "users",
}


def _tables(url: str) -> set[str]:
    eng = create_engine(url)
    try:
        return set(inspect(eng).get_table_names())
    finally:
        eng.dispose()


def test_upgrade_downgrade_upgrade_cycle(pg_database: str, point_app_at) -> None:  # type: ignore[no-untyped-def]
    point_app_at(pg_database)
    cfg = alembic_config()
    command.upgrade(cfg, "head")
    assert _tables(pg_database) == EXPECTED_TABLES
    command.downgrade(cfg, "base")
    assert _tables(pg_database) == {"alembic_version"}
    command.upgrade(cfg, "head")
    assert _tables(pg_database) == EXPECTED_TABLES


def test_roles_seeded_and_no_default_users(pg_database: str, point_app_at) -> None:  # type: ignore[no-untyped-def]
    point_app_at(pg_database)
    command.upgrade(alembic_config(), "head")
    eng = create_engine(pg_database)
    with eng.connect() as conn:
        roles = {r[0] for r in conn.execute(text("SELECT name FROM roles"))}
        users = conn.execute(text("SELECT count(*) FROM users")).scalar_one()
    eng.dispose()
    assert roles == {"admin", "analyst", "viewer"}
    assert users == 0  # migrations must never create credentials


def test_models_and_migrations_have_no_drift(pg_database: str, point_app_at) -> None:  # type: ignore[no-untyped-def]
    point_app_at(pg_database)
    command.upgrade(alembic_config(), "head")
    eng = create_engine(pg_database)
    with eng.connect() as conn:
        ctx = MigrationContext.configure(conn, opts={"compare_type": True})
        diff = compare_metadata(ctx, Base.metadata)
    eng.dispose()
    assert diff == [], f"ORM models and migration differ: {diff}"


def test_constraints_enforced(pg_database: str, point_app_at) -> None:  # type: ignore[no-untyped-def]
    point_app_at(pg_database)
    command.upgrade(alembic_config(), "head")
    eng = create_engine(pg_database)
    insert = text(
        "INSERT INTO users (email, username, password_hash, role_id) "
        "VALUES (:e, :u, 'argon2-hash-placeholder', (SELECT id FROM roles WHERE name='viewer'))"
    )
    with eng.begin() as conn:
        conn.execute(insert, {"e": "Alice@Example.com", "u": "alice"})
    with pytest.raises(IntegrityError), eng.begin() as conn:  # case-insensitive e-mail unique
        conn.execute(insert, {"e": "alice@example.COM", "u": "alice2"})
    with pytest.raises(IntegrityError), eng.begin() as conn:  # invalid role name
        conn.execute(text("INSERT INTO roles (name, description) VALUES ('root', '')"))
    with pytest.raises(IntegrityError), eng.begin() as conn:  # invalid audit outcome
        conn.execute(text("INSERT INTO audit_logs (action, outcome) VALUES ('x', 'maybe')"))
    with pytest.raises(IntegrityError), eng.begin() as conn:  # role in use cannot be deleted
        conn.execute(text("DELETE FROM roles WHERE name='viewer'"))
    eng.dispose()


def test_timestamps_are_timezone_aware(pg_database: str, point_app_at) -> None:  # type: ignore[no-untyped-def]
    point_app_at(pg_database)
    command.upgrade(alembic_config(), "head")
    eng = create_engine(pg_database)
    with eng.connect() as conn:
        types = {
            (r[0], r[1]): r[2]
            for r in conn.execute(
                text(
                    "SELECT table_name, column_name, data_type FROM information_schema.columns "
                    "WHERE column_name IN ('created_at','updated_at','expires_at')"
                )
            )
        }
    eng.dispose()
    assert types and all(v == "timestamp with time zone" for v in types.values())


def test_ready_ok_at_head_and_behind_otherwise(pg_database: str, point_app_at) -> None:  # type: ignore[no-untyped-def]
    point_app_at(pg_database)
    cfg = alembic_config()
    app = create_app(make_settings(database_url=pg_database))
    with TestClient(app) as c:
        # empty database: reachable but no migration applied
        r = c.get("/api/v1/system/ready")
        assert r.status_code == 503
        assert r.json()["checks"] == {"database": "ok", "migrations": "behind"}
        command.upgrade(cfg, "head")
        r = c.get("/api/v1/system/ready")
        assert r.status_code == 200
        assert r.json() == {"status": "ready", "checks": {"database": "ok", "migrations": "ok"}}
    database.get_engine().dispose()
