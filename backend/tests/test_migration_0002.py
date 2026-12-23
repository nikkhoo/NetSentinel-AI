"""Migration 0002 (BC-T4, DECISIONS.md D-030) on a real PostgreSQL. Skipped, never passed, without one."""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from contextlib import contextmanager

import pytest
from alembic import command
from app.core.migrations import alembic_config
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import Connection
from sqlalchemy.exc import DatabaseError, IntegrityError

pytestmark = pytest.mark.db

HASH = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$aGFzaGhhc2hoYXNoaGFzaA"
TOKEN_A = "a" * 64
TOKEN_B = "b" * 64


@contextmanager
def _conn(url: str) -> Iterator[Connection]:
    eng = create_engine(url)
    try:
        with eng.begin() as conn:
            yield conn
    finally:
        eng.dispose()


def _insert_user(conn: Connection, username: str, email: str | None = None) -> uuid.UUID:
    return conn.execute(  # type: ignore[no-any-return]
        text(
            "INSERT INTO users (email, username, password_hash, role_id) "
            "VALUES (:e, :u, :h, (SELECT id FROM roles WHERE name = 'viewer')) RETURNING id"
        ),
        {"e": email or f"{username.lower()}@example.test", "u": username, "h": HASH},
    ).scalar_one()


def _insert_token(
    conn: Connection,
    user_id: uuid.UUID,
    token_hash: str,
    *,
    replaced_by: uuid.UUID | None = None,
    user_agent: str | None = None,
) -> uuid.UUID:
    """Insert through the 0002 schema (the two new columns exist only from 0002 on)."""
    return conn.execute(  # type: ignore[no-any-return]
        text(
            "INSERT INTO refresh_tokens "
            "(user_id, token_hash, family_id, expires_at, replaced_by, user_agent) "
            "VALUES (:u, :h, gen_random_uuid(), now() + interval '1 day', :r, :a) RETURNING id"
        ),
        {"u": user_id, "h": token_hash, "r": replaced_by, "a": user_agent},
    ).scalar_one()


def _columns(url: str, table: str) -> set[str]:
    eng = create_engine(url)
    try:
        return {c["name"] for c in inspect(eng).get_columns(table)}
    finally:
        eng.dispose()


def _indexes(url: str, table: str) -> set[str]:
    eng = create_engine(url)
    try:
        return {i["name"] for i in inspect(eng).get_indexes(table) if i["name"]}
    finally:
        eng.dispose()


def test_up_down_up_for_revision_0002(pg_database: str, point_app_at) -> None:  # type: ignore[no-untyped-def]
    point_app_at(pg_database)
    cfg = alembic_config()
    command.upgrade(cfg, "0001")
    assert "must_change_password" not in _columns(pg_database, "users")
    command.upgrade(cfg, "0002")
    assert "must_change_password" in _columns(pg_database, "users")
    assert {"replaced_by", "user_agent"} <= _columns(pg_database, "refresh_tokens")
    assert "uq_users_username_lower" in _indexes(pg_database, "users")
    command.downgrade(cfg, "0001")
    assert "must_change_password" not in _columns(pg_database, "users")
    assert not {"replaced_by", "user_agent"} & _columns(pg_database, "refresh_tokens")
    assert "uq_users_username_lower" not in _indexes(pg_database, "users")
    command.upgrade(cfg, "head")
    assert "must_change_password" in _columns(pg_database, "users")


def test_existing_rows_get_defaults_and_mixed_case_names_are_not_rewritten(
    pg_database: str,
    point_app_at,  # type: ignore[no-untyped-def]
) -> None:
    point_app_at(pg_database)
    cfg = alembic_config()
    command.upgrade(cfg, "0001")
    with _conn(pg_database) as conn:
        uid = _insert_user(conn, "Alice")
        conn.execute(
            text(
                "INSERT INTO refresh_tokens (user_id, token_hash, family_id, expires_at) "
                "VALUES (:u, :h, gen_random_uuid(), now() + interval '1 day')"
            ),
            {"u": uid, "h": TOKEN_A},
        )
    command.upgrade(cfg, "0002")
    with _conn(pg_database) as conn:
        row = conn.execute(text("SELECT username, must_change_password FROM users")).one()
        tok = conn.execute(text("SELECT replaced_by, user_agent FROM refresh_tokens")).one()
    assert row.username == "Alice"  # never rewritten by the migration
    assert row.must_change_password is False
    assert tok.replaced_by is None and tok.user_agent is None


def test_colliding_usernames_abort_the_migration_and_change_nothing(
    pg_database: str,
    point_app_at,  # type: ignore[no-untyped-def]
) -> None:
    point_app_at(pg_database)
    cfg = alembic_config()
    command.upgrade(cfg, "0001")
    with _conn(pg_database) as conn:
        _insert_user(conn, "Alice", "a1@example.test")
        _insert_user(conn, "alice", "a2@example.test")
        _insert_user(conn, "bob")
    with pytest.raises(RuntimeError) as exc:
        command.upgrade(cfg, "0002")
    message = str(exc.value)
    assert "'alice' (2 accounts)" in message and "bob" not in message
    assert "Nothing was changed" in message
    # nothing merged, renamed or migrated
    with _conn(pg_database) as conn:
        names = sorted(conn.execute(text("SELECT username FROM users")).scalars())
        version = conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
    assert names == ["Alice", "alice", "bob"]
    assert version == "0001"
    assert "must_change_password" not in _columns(pg_database, "users")
    assert "uq_users_username_lower" not in _indexes(pg_database, "users")


def test_username_unique_ignoring_case_after_upgrade(pg_database: str, point_app_at) -> None:  # type: ignore[no-untyped-def]
    point_app_at(pg_database)
    command.upgrade(alembic_config(), "head")
    with _conn(pg_database) as conn:
        _insert_user(conn, "carol", "c1@example.test")
    with pytest.raises(IntegrityError) as exc, _conn(pg_database) as conn:
        _insert_user(conn, "CAROL", "c2@example.test")
    assert "uq_users_username_lower" in str(exc.value)


def test_replaced_by_is_a_self_foreign_key_that_sets_null(pg_database: str, point_app_at) -> None:  # type: ignore[no-untyped-def]
    point_app_at(pg_database)
    command.upgrade(alembic_config(), "head")
    with _conn(pg_database) as conn:
        uid = _insert_user(conn, "dave")
        new_id = _insert_token(conn, uid, TOKEN_B)
        old_id = _insert_token(conn, uid, TOKEN_A, replaced_by=new_id)
    with pytest.raises(IntegrityError), _conn(pg_database) as conn:
        _insert_token(conn, uid, "c" * 64, replaced_by=uuid.uuid4())  # dangling reference
    with _conn(pg_database) as conn:
        conn.execute(text("DELETE FROM refresh_tokens WHERE id = :i"), {"i": new_id})
        replaced = conn.execute(
            text("SELECT replaced_by FROM refresh_tokens WHERE id = :i"), {"i": old_id}
        ).scalar_one()
    assert replaced is None  # ON DELETE SET NULL; the old token itself survives


def test_user_agent_length_is_capped_by_the_database(pg_database: str, point_app_at) -> None:  # type: ignore[no-untyped-def]
    point_app_at(pg_database)
    command.upgrade(alembic_config(), "head")
    with _conn(pg_database) as conn:
        uid = _insert_user(conn, "erin")
        _insert_token(conn, uid, TOKEN_A, user_agent="u" * 1024)
    with pytest.raises((IntegrityError, DatabaseError)) as exc, _conn(pg_database) as conn:
        _insert_token(conn, uid, TOKEN_B, user_agent="u" * 1025)
    assert "user_agent_max_length" in str(exc.value)


def test_tokens_cascade_when_the_user_is_deleted(pg_database: str, point_app_at) -> None:  # type: ignore[no-untyped-def]
    point_app_at(pg_database)
    command.upgrade(alembic_config(), "head")
    with _conn(pg_database) as conn:
        uid = _insert_user(conn, "frank")
        first = _insert_token(conn, uid, TOKEN_A)
        _insert_token(conn, uid, TOKEN_B, replaced_by=first)
        conn.execute(text("DELETE FROM users WHERE id = :i"), {"i": uid})
        assert conn.execute(text("SELECT count(*) FROM refresh_tokens")).scalar_one() == 0
