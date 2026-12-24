"""SystemEventService semantics on PostgreSQL (BC-T5): independent transaction, mirrored log, never raises."""

from __future__ import annotations

import logging
import uuid

import pytest
from app.models.system import SystemEvent
from app.repositories.system_events import SystemEventRepository
from app.services.system_events import EventLevel, SystemEventService
from sqlalchemy import Engine, select, text
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session, sessionmaker

pytestmark = pytest.mark.db

SECRET = "hunter2-very-secret"


@pytest.fixture
def factory(migrated_engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=migrated_engine, expire_on_commit=False)


def _rows(factory: sessionmaker[Session]) -> list[SystemEvent]:
    with factory() as fresh:
        return list(fresh.execute(select(SystemEvent).order_by(SystemEvent.id)).scalars())


@pytest.mark.parametrize("level", list(EventLevel))
def test_every_level_is_persisted_and_mirrored_to_the_log(
    factory: sessionmaker[Session], level: EventLevel, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.DEBUG, logger="netsentinel.system_events"):
        assert SystemEventService(factory).record(
            level=level, component="ingest", message="started", details={"n": 1, "token": SECRET}
        )
    (row,) = _rows(factory)
    assert (row.level, row.component, row.message) == (level.value, "ingest", "started")
    assert row.details == {"n": 1, "token": "[REDACTED]"}
    (rec,) = caplog.records
    assert rec.levelno == {"debug": 10, "info": 20, "warning": 30, "error": 40, "critical": 50}[level.value]
    assert rec.event_component == "ingest" and rec.event_message == "started"  # type: ignore[attr-defined]
    assert SECRET not in caplog.text


def test_event_survives_rollback_of_the_callers_transaction(factory: sessionmaker[Session]) -> None:
    marker = uuid.uuid4().hex
    with factory() as business:
        business.execute(text("INSERT INTO audit_logs (action, outcome) VALUES ('x','success')"))
        assert SystemEventService(factory).record(level="error", component="job", message=marker)
        business.rollback()
    with factory() as fresh:
        assert fresh.execute(text("SELECT count(*) FROM audit_logs")).scalar_one() == 0
    assert [r.message for r in _rows(factory)] == [marker]


def test_event_uses_a_different_connection_than_the_caller(factory: sessionmaker[Session]) -> None:
    seen: list[Session] = []

    def spying() -> Session:
        s = factory()
        seen.append(s)
        return s

    with factory() as caller:
        SystemEventService(spying).record(level="info", component="c", message="m")
        assert seen[0] is not caller


def test_repository_use_is_in_the_callers_transaction_and_rolls_back_with_it(
    factory: sessionmaker[Session],
) -> None:
    with factory() as s:
        row = SystemEventRepository(s).add(level="info", component="c", message="m")
        assert row.id is not None  # flushed, not committed
        s.rollback()
    assert _rows(factory) == []


def test_repository_relies_on_the_check_constraint_for_bad_levels(factory: sessionmaker[Session]) -> None:
    with factory() as s, pytest.raises(IntegrityError):
        SystemEventRepository(s).add(level="fatal", component="c", message="m")


def test_invalid_level_is_rejected_logged_and_not_written(
    factory: sessionmaker[Session], caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.DEBUG, logger="netsentinel.system_events"):
        assert SystemEventService(factory).record(level="fatal", component="c", message="m") is False
    assert _rows(factory) == [] and [r.levelno for r in caplog.records] == [logging.ERROR]


def test_database_down_returns_false_without_raising_and_still_logs_the_event(
    caplog: pytest.LogCaptureFixture,
) -> None:
    def boom() -> Session:
        raise OperationalError("INSERT", {"p": SECRET}, Exception(f"refused {SECRET}"))

    with caplog.at_level(logging.DEBUG, logger="netsentinel.system_events"):
        ok = SystemEventService(boom).record(
            level="critical", component="db", message="pool exhausted", details={"x": SECRET}
        )
    assert ok is False
    levels = [r.levelno for r in caplog.records]
    assert levels == [logging.CRITICAL, logging.ERROR]  # mirror first, then the persist failure
    assert SECRET not in caplog.text and all(r.exc_info is None for r in caplog.records)


def test_persist_failure_level_depends_on_event_level(caplog: pytest.LogCaptureFixture) -> None:
    def boom() -> Session:
        raise OperationalError("INSERT", {}, Exception("down"))

    svc = SystemEventService(boom)
    with caplog.at_level(logging.DEBUG, logger="netsentinel.system_events"):
        svc.record(level="info", component="c", message="m")
        svc.record(level="error", component="c", message="m")
    failures = [r.levelno for r in caplog.records if r.getMessage() == "system event write failed"]
    assert failures == [logging.WARNING, logging.ERROR]


def test_database_write_failure_from_the_server_leaves_no_row(
    migrated_engine: Engine, factory: sessionmaker[Session]
) -> None:
    with migrated_engine.begin() as conn:
        conn.execute(text("ALTER TABLE system_events ADD CONSTRAINT never CHECK (message <> 'poison')"))
    assert SystemEventService(factory).record(level="info", component="c", message="poison") is False
    assert _rows(factory) == []
    assert SystemEventService(factory).record(level="info", component="c", message="fine") is True


def test_text_fields_are_cleaned_and_capped(factory: sessionmaker[Session]) -> None:
    assert SystemEventService(factory).record(
        level="info", component="c\x00" + "x" * 200, message="m\x00" * 2000, details={"big": "z" * 100_000}
    )
    (row,) = _rows(factory)
    assert len(row.component) == 64 and len(row.message) == 1000 and "\x00" not in row.message
    assert row.details == {"big": "z" * 2048 + "…"}


def test_blank_component_becomes_unknown(factory: sessionmaker[Session]) -> None:
    assert SystemEventService(factory).record(level="info", component="  \x00 ", message="m")
    assert _rows(factory)[0].component == "unknown"


def test_base_exceptions_propagate() -> None:
    def interrupt() -> Session:
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        SystemEventService(interrupt).record(level="info", component="c", message="m")
