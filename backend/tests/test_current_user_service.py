"""CurrentUserService on PostgreSQL: DB-sourced role, own read Session, caller Session untouched (BC-T6)."""

from __future__ import annotations

import dataclasses
import uuid

import pytest
from app.models.auth import Role, User
from app.security.permissions import CurrentUser, Permission, permissions_for_role
from app.services.current_user import CurrentUserService
from ns_authsupport import make_user
from sqlalchemy import Engine, select, text, update
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker

pytestmark = pytest.mark.db


@pytest.fixture
def factory(migrated_engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=migrated_engine, expire_on_commit=False)


@pytest.mark.parametrize("role", ["viewer", "analyst", "admin"])
def test_loads_each_role_with_its_permissions(factory: sessionmaker[Session], role: str) -> None:
    uid = make_user(factory, f"u_{role}", role)
    user = CurrentUserService(factory).load(uid)
    assert user == CurrentUser(uid, f"u_{role}", role, permissions_for_role(role), False)
    assert isinstance(user.permissions, frozenset) and all(
        isinstance(p, Permission) for p in user.permissions
    )


def test_result_is_a_plain_value_object_without_orm_or_email(factory: sessionmaker[Session]) -> None:
    user = CurrentUserService(factory).load(make_user(factory, "plain", "analyst"))
    assert user is not None
    assert type(user) is CurrentUser
    for field in dataclasses.fields(user):
        assert not isinstance(getattr(user, field.name), (User, Role))
    assert "example.test" not in repr(user) and "argon2" not in repr(user)


def test_must_change_password_is_reported(factory: sessionmaker[Session]) -> None:
    user = CurrentUserService(factory).load(make_user(factory, "mcp", must_change=True))
    assert user is not None and user.must_change_password is True


def test_missing_and_inactive_users_give_none(factory: sessionmaker[Session]) -> None:
    service = CurrentUserService(factory)
    assert service.load(uuid.uuid4()) is None
    assert service.load(make_user(factory, "gone", "admin", active=False)) is None


def test_role_and_activity_are_read_fresh_on_every_call(factory: sessionmaker[Session]) -> None:
    uid = make_user(factory, "changing", "admin")
    service = CurrentUserService(factory)
    first = service.load(uid)
    assert first is not None and Permission.USERS_MANAGE in first.permissions
    with factory() as s:
        viewer_id = s.execute(select(Role.id).where(Role.name == "viewer")).scalar_one()
        s.execute(update(User).where(User.id == uid).values(role_id=viewer_id))
        s.commit()
    demoted = service.load(uid)
    assert (
        demoted is not None
        and demoted.role == "viewer"
        and Permission.USERS_MANAGE not in demoted.permissions
    )
    with factory() as s:
        s.execute(update(User).where(User.id == uid).values(is_active=False))
        s.commit()
    assert service.load(uid) is None


class _SpyFactory:
    def __init__(self, factory: sessionmaker[Session]) -> None:
        self._factory = factory
        self.sessions: list[Session] = []

    def __call__(self) -> Session:
        session = self._factory()
        self.sessions.append(session)
        return session


def test_caller_session_pending_work_survives_and_the_read_session_is_independent_and_closed(
    migrated_engine: Engine, factory: sessionmaker[Session]
) -> None:
    uid = make_user(factory, "reader", "analyst")
    spy = _SpyFactory(factory)
    marker = uuid.uuid4().hex
    with factory() as caller:
        caller.execute(
            text("INSERT INTO system_events (level, component, message) VALUES ('info','t',:m)"),
            {"m": marker},
        )
        caller_pid = caller.execute(text("SELECT pg_backend_pid()")).scalar_one()
        assert caller.in_transaction()
        checked_out_before = migrated_engine.pool.checkedout()  # type: ignore[attr-defined]

        user = CurrentUserService(spy).load(uid)

        assert user is not None and user.username == "reader"
        # the caller's transaction was neither committed nor rolled back, and is still usable
        assert caller.in_transaction()
        assert (
            caller.execute(
                text("SELECT count(*) FROM system_events WHERE message = :m"), {"m": marker}
            ).scalar_one()
            == 1
        )
        assert caller.execute(text("SELECT pg_backend_pid()")).scalar_one() == caller_pid
        # the read used a different Session, a different connection, and gave the connection back
        assert len(spy.sessions) == 1 and spy.sessions[0] is not caller
        assert not spy.sessions[0].in_transaction()
        assert migrated_engine.pool.checkedout() == checked_out_before  # type: ignore[attr-defined]
        # and the pending change commits normally afterwards
        caller.commit()
    with factory() as fresh:
        assert (
            fresh.execute(
                text("SELECT count(*) FROM system_events WHERE message = :m"), {"m": marker}
            ).scalar_one()
            == 1
        )


def test_caller_rollback_still_works_after_a_load(factory: sessionmaker[Session]) -> None:
    uid = make_user(factory, "reader2")
    marker = uuid.uuid4().hex
    with factory() as caller:
        caller.execute(
            text("INSERT INTO system_events (level, component, message) VALUES ('info','t',:m)"),
            {"m": marker},
        )
        CurrentUserService(factory).load(uid)
        caller.rollback()
    with factory() as fresh:
        assert (
            fresh.execute(
                text("SELECT count(*) FROM system_events WHERE message = :m"), {"m": marker}
            ).scalar_one()
            == 0
        )


def test_the_read_session_is_closed_even_when_the_query_fails() -> None:
    closed: list[bool] = []

    class Boom(Session):
        def execute(self, *args: object, **kwargs: object) -> object:  # type: ignore[override]
            raise OperationalError("SELECT", {}, Exception("db down"))

        def close(self) -> None:
            closed.append(True)
            super().close()

    with pytest.raises(OperationalError):
        CurrentUserService(lambda: Boom()).load(uuid.uuid4())
    assert closed == [True]


def test_only_committed_data_is_visible_to_authentication(factory: sessionmaker[Session]) -> None:
    """Documented consequence of the independent read Session."""
    with factory() as caller:
        role_id = caller.execute(select(Role.id).where(Role.name == "viewer")).scalar_one()
        from app.repositories.users import UserRepository

        pending = UserRepository(caller).create(
            username="pending", password_hash="$argon2id$x", role_id=role_id, email="p@e.test"
        )
        assert CurrentUserService(factory).load(pending.id) is None
        caller.rollback()
