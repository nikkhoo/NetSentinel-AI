"""AuditService on PostgreSQL: independent transaction, failure semantics, scrubbing (BC-T5)."""

from __future__ import annotations

import logging
import threading
import time
import uuid
from collections.abc import Callable

import pytest
from app.models.auth import Role, User
from app.models.system import AuditLog
from app.repositories.audit_logs import AuditLogRepository
from app.repositories.users import UserRepository
from app.services.audit import AuditAction, AuditOutcome, AuditService, is_security_event
from sqlalchemy import Engine, select, text
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session, sessionmaker

pytestmark = pytest.mark.db

HASH = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$aGFzaGhhc2hoYXNoaGFzaA"
SECRET = "hunter2-very-secret"


@pytest.fixture
def factory(migrated_engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=migrated_engine, expire_on_commit=False)


@pytest.fixture
def service(factory: sessionmaker[Session]) -> AuditService:
    return AuditService(factory, lock_timeout_ms=500)


def _user(factory: sessionmaker[Session], name: str = "alice") -> uuid.UUID:
    with factory() as s:
        role_id = s.execute(select(Role.id).where(Role.name == "viewer")).scalar_one()
        user = UserRepository(s).create(
            username=name, password_hash=HASH, role_id=role_id, email=f"{name}@e.test"
        )
        s.commit()
        return user.id


def _rows(factory: sessionmaker[Session]) -> list[AuditLog]:
    with factory() as fresh:  # a brand-new Session: only committed data is visible
        return list(fresh.execute(select(AuditLog).order_by(AuditLog.id)).scalars())


def _failing_factory(error: Exception) -> Callable[[], Session]:
    def boom() -> Session:
        raise error

    return boom


# ---- outcomes --------------------------------------------------------------------------------------


@pytest.mark.parametrize("outcome", list(AuditOutcome))
def test_a_row_is_written_for_success_failure_and_denied(
    service: AuditService, factory: sessionmaker[Session], outcome: AuditOutcome
) -> None:
    actor = _user(factory)
    assert service.record(
        actor_id=actor,
        action=AuditAction.AUTH_LOGIN,
        outcome=outcome,
        resource_type="user",
        resource_id=str(actor),
        client_ip="203.0.113.9",
        user_agent="pytest/1.0",
        details={"reason": "because", "password": SECRET},
    )
    (row,) = _rows(factory)
    assert (row.actor_id, row.action, row.outcome) == (actor, "auth.login", outcome.value)
    assert (row.resource_type, row.resource_id) == ("user", str(actor))
    assert str(row.client_ip) == "203.0.113.9" and row.user_agent == "pytest/1.0"
    assert row.details == {"reason": "because", "password": "[REDACTED]"}
    assert row.created_at is not None


def test_plain_string_action_and_outcome_and_anonymous_actor_are_accepted(
    service: AuditService, factory: sessionmaker[Session]
) -> None:
    assert service.record(actor_id=None, action="auth.login", outcome="failure", details=None)
    (row,) = _rows(factory)
    assert row.actor_id is None and row.details is None and row.client_ip is None


def test_every_declared_action_is_writable(service: AuditService, factory: sessionmaker[Session]) -> None:
    for action in AuditAction:
        assert service.record(actor_id=None, action=action, outcome=AuditOutcome.SUCCESS)
    assert [r.action for r in _rows(factory)] == [a.value for a in AuditAction]


def test_security_event_classification() -> None:
    assert is_security_event("auth.login", "success") and is_security_event("user.create", "success")
    assert is_security_event("alerts.export", "denied") and is_security_event("nonsense", "success")
    assert not is_security_event("alert.status_change", "failure") and not is_security_event(
        "alerts.export", "success"
    )


# ---- independence from the caller's transaction ----------------------------------------------------


def test_audit_uses_a_different_session_and_connection_than_the_caller(
    factory: sessionmaker[Session],
) -> None:
    seen: list[Session] = []

    def spying_factory() -> Session:
        s = factory()
        seen.append(s)
        return s

    with factory() as caller:
        caller_pid = caller.execute(text("SELECT pg_backend_pid()")).scalar_one()
        AuditService(spying_factory).record(actor_id=None, action="auth.login", outcome="success")
        assert len(seen) == 1 and seen[0] is not caller
        with seen[0] as audit_session:
            assert audit_session.execute(text("SELECT pg_backend_pid()")).scalar_one() != caller_pid


def test_the_default_factory_is_the_process_sessionmaker_not_a_caller_session(
    migrated_engine: Engine, factory: sessionmaker[Session]
) -> None:
    assert AuditService().record(actor_id=None, action="auth.login", outcome="success")
    assert len(_rows(factory)) == 1


@pytest.mark.parametrize("record_before_rollback", [True, False])
def test_audit_row_survives_rollback_of_the_business_transaction(
    service: AuditService, factory: sessionmaker[Session], record_before_rollback: bool
) -> None:
    actor = _user(factory)
    with factory() as business:
        business.execute(text("UPDATE users SET failed_login_count = 7 WHERE id = :i"), {"i": actor})
        marker = uuid.uuid4().hex
        business.execute(
            text("INSERT INTO system_events (level, component, message) VALUES ('info','t',:m)"),
            {"m": marker},
        )
        if record_before_rollback:
            assert service.record(
                actor_id=None, action="alert.status_change", outcome="failure", details={"m": marker}
            )
        business.rollback()
        if not record_before_rollback:
            assert service.record(
                actor_id=None, action="alert.status_change", outcome="failure", details={"m": marker}
            )
    with factory() as fresh:
        assert (
            fresh.execute(
                text("SELECT count(*) FROM system_events WHERE message = :m"), {"m": marker}
            ).scalar_one()
            == 0
        )
        assert fresh.execute(select(User.failed_login_count).where(User.id == actor)).scalar_one() == 0
    (row,) = _rows(factory)
    assert row.outcome == "failure" and row.details == {"m": marker}


def test_audit_commit_does_not_commit_the_callers_pending_work(
    service: AuditService, factory: sessionmaker[Session]
) -> None:
    with factory() as business:
        marker = uuid.uuid4().hex
        business.execute(
            text("INSERT INTO system_events (level, component, message) VALUES ('info','t',:m)"),
            {"m": marker},
        )
        assert service.record(actor_id=None, action="auth.login", outcome="success")
        with factory() as fresh:
            assert (
                fresh.execute(
                    text("SELECT count(*) FROM system_events WHERE message = :m"), {"m": marker}
                ).scalar_one()
                == 0
            )
        business.rollback()


def test_audit_record_inside_an_except_block_preserves_the_original_exception(
    factory: sessionmaker[Session],
) -> None:
    broken = AuditService(_failing_factory(OperationalError("SELECT 1", {"p": SECRET}, Exception("db down"))))
    with pytest.raises(ValueError, match="business") as caught:
        try:
            raise ValueError("business")
        except ValueError:
            assert broken.record(actor_id=None, action="alert.status_change", outcome="failure") is False
            raise
    assert caught.value.__context__ is None  # nothing replaced or chained onto the business error


# ---- failures --------------------------------------------------------------------------------------


def test_fk_violation_returns_false_and_leaves_no_row_security_event_logs_error(
    service: AuditService, factory: sessionmaker[Session], caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.DEBUG, logger="netsentinel.audit"):
        ok = service.record(
            actor_id=uuid.uuid4(),
            action="auth.login",
            outcome="failure",
            details={"note": SECRET, "password": SECRET},
        )
    assert ok is False and _rows(factory) == []
    (rec,) = [r for r in caplog.records if r.name == "netsentinel.audit"]
    assert rec.levelno == logging.ERROR
    assert (rec.audit_action, rec.audit_outcome, rec.error_type, rec.sqlstate) == (  # type: ignore[attr-defined]
        "auth.login", "failure", "IntegrityError", "23503",
    )  # fmt: skip
    assert SECRET not in caplog.text and SECRET not in str(rec.__dict__) and rec.exc_info is None


def test_non_security_failure_logs_warning(service: AuditService, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.DEBUG, logger="netsentinel.audit"):
        assert service.record(actor_id=uuid.uuid4(), action="alerts.export", outcome="success") is False
    (rec,) = [r for r in caplog.records if r.name == "netsentinel.audit"]
    assert rec.levelno == logging.WARNING


def test_denied_failure_is_a_security_event_even_for_a_non_auth_action(
    service: AuditService, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.DEBUG, logger="netsentinel.audit"):
        assert service.record(actor_id=uuid.uuid4(), action="alerts.export", outcome="denied") is False
    assert [r.levelno for r in caplog.records if r.name == "netsentinel.audit"] == [logging.ERROR]


def test_database_unavailable_returns_false_and_logs_without_leaking(
    caplog: pytest.LogCaptureFixture,
) -> None:
    error = OperationalError(
        "INSERT ... VALUES (:p)", {"p": SECRET}, Exception(f"connection refused {SECRET}")
    )
    with caplog.at_level(logging.DEBUG, logger="netsentinel.audit"):
        assert AuditService(_failing_factory(error)).record(
            actor_id=None, action="user.create", outcome="success", details={"x": SECRET}
        ) is False  # fmt: skip
    assert SECRET not in caplog.text
    (rec,) = [r for r in caplog.records if r.name == "netsentinel.audit"]
    assert rec.levelno == logging.ERROR and rec.error_type == "OperationalError"  # type: ignore[attr-defined]


def test_commit_failure_leaves_no_row_and_returns_false(
    migrated_engine: Engine, factory: sessionmaker[Session], caplog: pytest.LogCaptureFixture
) -> None:
    class CommitBoom(Session):
        def commit(self) -> None:
            raise OperationalError("COMMIT", {}, Exception("server closed the connection"))

    svc = AuditService(sessionmaker(bind=migrated_engine, class_=CommitBoom, expire_on_commit=False))
    with caplog.at_level(logging.DEBUG, logger="netsentinel.audit"):
        assert svc.record(actor_id=None, action="auth.login", outcome="success") is False
    assert _rows(factory) == []


def test_a_failing_rollback_does_not_escape(migrated_engine: Engine, factory: sessionmaker[Session]) -> None:
    class Broken(Session):
        def rollback(self) -> None:
            raise RuntimeError("rollback exploded")

    svc = AuditService(sessionmaker(bind=migrated_engine, class_=Broken, expire_on_commit=False))
    assert svc.record(actor_id=uuid.uuid4(), action="auth.login", outcome="failure") is False
    assert _rows(factory) == []


def test_unknown_action_or_outcome_is_rejected_and_logged(
    service: AuditService, factory: sessionmaker[Session], caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.DEBUG, logger="netsentinel.audit"):
        assert service.record(actor_id=None, action="made.up", outcome="success") is False
        assert service.record(actor_id=None, action="auth.login", outcome="maybe") is False
    assert _rows(factory) == []
    assert [r.levelno for r in caplog.records if r.name == "netsentinel.audit"] == [logging.ERROR] * 2


def test_base_exceptions_are_not_swallowed() -> None:
    with pytest.raises(KeyboardInterrupt):
        AuditService(_failing_factory(KeyboardInterrupt())).record(
            actor_id=None, action="auth.login", outcome="success"
        )


def test_audit_write_does_not_hang_when_the_caller_holds_a_conflicting_lock(
    factory: sessionmaker[Session],
) -> None:
    """The audit insert needs FOR KEY SHARE on the actor; a caller locking the user blocks it: time out."""
    actor = _user(factory)
    svc = AuditService(factory, lock_timeout_ms=300)
    with factory() as business:
        business.execute(text("SELECT id FROM users WHERE id = :i FOR UPDATE"), {"i": actor})
        started = time.monotonic()
        assert svc.record(actor_id=actor, action="auth.login", outcome="failure") is False
        assert time.monotonic() - started < 5
        business.rollback()
    assert _rows(factory) == []
    assert (
        svc.record(actor_id=actor, action="auth.login", outcome="failure") is True
    )  # after the lock is gone


def test_concurrent_writers_all_land(factory: sessionmaker[Session]) -> None:
    svc = AuditService(factory)
    results: list[bool] = []

    def work() -> None:
        results.append(svc.record(actor_id=None, action="auth.refresh", outcome="success"))

    threads = [threading.Thread(target=work) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert results == [True] * 8 and len(_rows(factory)) == 8


# ---- field handling --------------------------------------------------------------------------------


def test_bad_client_ip_becomes_null_and_text_fields_are_cleaned_and_capped(
    service: AuditService, factory: sessionmaker[Session]
) -> None:
    assert service.record(
        actor_id=None, action="auth.login", outcome="failure", client_ip="not-an-ip",
        user_agent="UA\x00\x1b[31m" + "a" * 5000, resource_type="t\x00" * 100, resource_id="\ud800r" * 500,
    )  # fmt: skip
    (row,) = _rows(factory)
    assert row.client_ip is None
    assert row.user_agent is not None and len(row.user_agent) == 1024 and "\x00" not in row.user_agent
    assert row.resource_type is not None and len(row.resource_type) <= 64 and "\x00" not in row.resource_type
    assert row.resource_id is not None and len(row.resource_id) <= 256


def test_oversized_details_are_stored_truncated_but_valid(
    service: AuditService, factory: sessionmaker[Session]
) -> None:
    assert service.record(
        actor_id=None,
        action="auth.login",
        outcome="failure",
        details={f"k{i:03d}": "v" * 300 for i in range(80)},
    )
    (row,) = _rows(factory)
    assert row.details is not None and row.details["_truncated"] is True
    with factory() as s:
        size = s.execute(text("SELECT octet_length(details::text) FROM audit_logs")).scalar_one()
    assert size <= 4096 + 400  # jsonb text adds spaces after separators


def test_nested_secrets_are_scrubbed_in_the_stored_row(
    service: AuditService, factory: sessionmaker[Session]
) -> None:
    assert service.record(
        actor_id=None, action="auth.login", outcome="failure",
        details={"request": {"headers": [{"Authorization": SECRET}], "body": {"new_password": SECRET}}},
    )  # fmt: skip
    (row,) = _rows(factory)
    assert SECRET not in str(row.details)


# ---- repository stays flush-only -------------------------------------------------------------------


def test_repository_flushes_but_never_commits(factory: sessionmaker[Session]) -> None:
    with factory() as s:
        row = AuditLogRepository(s).add(actor_id=None, action="auth.login", outcome="success")
        assert row.id is not None  # flushed
        s.rollback()
    assert _rows(factory) == []


@pytest.mark.parametrize("outcome", ["bogus", ""])
def test_repository_relies_on_the_check_constraint_for_bad_outcomes(
    factory: sessionmaker[Session], outcome: str
) -> None:
    with factory() as s, pytest.raises(IntegrityError):
        AuditLogRepository(s).add(actor_id=None, action="auth.login", outcome=outcome)
