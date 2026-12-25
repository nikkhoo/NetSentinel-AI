"""System-event service (BC-T5).

Semantics, deliberately different from the audit trail:

- A system event is operational telemetry (component started, job failed, ...), not a record of who did what.
- ``record`` writes in its **own independent transaction** (same helper as the audit service), so an event
  survives a rollback of the caller's transaction. Callers that want an event to commit or roll back together
  with their business data must use ``SystemEventRepository`` directly with their own Session.
- ``record`` **never raises** (``Exception``); it returns ``True`` only if the row was committed.
- Every event is **mirrored to the standard logger** at the matching level (component and message, never
  details) *before* the database write, so events are not lost during a database outage.
- A failed persist is logged at ERROR for ``error``/``critical`` events and WARNING otherwise, with only the
  exception class and SQLSTATE (no message, no details).
- There is no security classification; details are scrubbed and size-capped with the audit helpers.
- The component (64 characters) and the message (1000) are cleaned, then scrubbed of Bearer/Basic
  credentials, JWT-like strings and Argon2-looking hashes (each replaced by ``[REDACTED]``), then capped.
  This happens before anything is logged or persisted; the original text is never logged, even on failure.
"""

from __future__ import annotations

import enum
import logging
from typing import Any, Final

from sqlalchemy.orm import Session

from app.core.database import get_sessionmaker
from app.repositories.system_events import SystemEventRepository
from app.services.audit import (
    DEFAULT_LOCK_TIMEOUT_MS,
    DEFAULT_STATEMENT_TIMEOUT_MS,
    SessionFactory,
    clean_text,
    failure_fields,
    redact_secret_values,
    sanitize_details,
    write_independently,
)

logger = logging.getLogger("netsentinel.system_events")

MAX_COMPONENT_CHARS: Final = 64
MAX_MESSAGE_CHARS: Final = 1000


def _redacted(value: str, limit: int) -> str:
    """Clean, redact secret-looking spans, *then* cap, so a cut can never leave half a credential behind."""
    return clean_text(redact_secret_values(clean_text(str(value), 20 * limit)), limit)


class EventLevel(enum.StrEnum):
    DEBUG = "debug"
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


_LOG_LEVELS: Final = {
    EventLevel.DEBUG: logging.DEBUG,
    EventLevel.INFO: logging.INFO,
    EventLevel.WARNING: logging.WARNING,
    EventLevel.ERROR: logging.ERROR,
    EventLevel.CRITICAL: logging.CRITICAL,
}


class SystemEventService:
    def __init__(
        self,
        session_factory: SessionFactory | None = None,
        *,
        lock_timeout_ms: int = DEFAULT_LOCK_TIMEOUT_MS,
        statement_timeout_ms: int = DEFAULT_STATEMENT_TIMEOUT_MS,
    ) -> None:
        self._session_factory = session_factory
        self._lock_timeout_ms = lock_timeout_ms
        self._statement_timeout_ms = statement_timeout_ms

    def _new_session(self) -> Session:
        factory = self._session_factory or get_sessionmaker()
        return factory()

    def record(
        self,
        *,
        level: EventLevel | str,
        component: str,
        message: str,
        details: object = None,
    ) -> bool:
        """Persist one event in its own transaction. Returns True if committed. Never raises."""
        try:
            level_value = EventLevel(str(level))
            values: dict[str, Any] = {
                "level": level_value.value,
                "component": _redacted(component, MAX_COMPONENT_CHARS).strip() or "unknown",
                "message": _redacted(message, MAX_MESSAGE_CHARS),
                "details": sanitize_details(details),
            }
        except Exception as error:
            logger.error("system event rejected", extra=failure_fields(error))
            return False

        logger.log(
            _LOG_LEVELS[level_value],
            "system event",
            extra={"event_component": values["component"], "event_message": values["message"]},
        )
        try:
            write_independently(
                self._new_session,
                lambda session: SystemEventRepository(session).add(**values),
                lock_timeout_ms=self._lock_timeout_ms,
                statement_timeout_ms=self._statement_timeout_ms,
            )
        except Exception as error:
            severe = level_value in {EventLevel.ERROR, EventLevel.CRITICAL}
            logger.log(
                logging.ERROR if severe else logging.WARNING,
                "system event write failed",
                extra={
                    "event_level": level_value.value,
                    "event_component": values["component"],
                    **failure_fields(error),
                },
            )
            return False
        return True
