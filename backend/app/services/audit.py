"""Audit service (BC-T5, plan finding F12).

Guarantees
- **Independent transaction.** Every audit row is written through a *new* Session obtained from the
  service's session factory, i.e. its own database connection and its own short transaction. It never uses the
  request's Session, so the row survives a rollback of the business transaction, and a failed or denied
  request still leaves its trace. The audit session commits (or rolls back) only itself.
- **Never masks the caller's error.** ``record`` catches every ``Exception`` and returns ``False`` instead of
  raising, so calling it from an ``except`` block cannot replace the original exception. (``BaseException``
  such as ``KeyboardInterrupt`` is not caught.)
- **Failures are loud but leak nothing.** A failed write is logged (ERROR for security events: any DENIED
  outcome, any ``auth.*`` or ``user.*`` action and any unknown action; WARNING otherwise) with the action,
  outcome, exception *class* and SQLSTATE only. The exception message, the traceback and ``details`` are
  never logged, because SQLAlchemy error text embeds the bound parameters.
- **Bounded waiting.** The audit transaction sets ``lock_timeout`` and ``statement_timeout`` so it cannot
  hang. This matters: if the business transaction holds a conflicting lock on the actor's ``users`` row
  (the audit insert takes a ``FOR KEY SHARE`` lock through the foreign key) the audit write would otherwise
  wait for the very transaction that is waiting for it. It times out, is logged, and returns ``False``.
- **Repositories stay flush-only.** The transaction boundary lives here, not in ``AuditLogRepository``.

Details (``sanitize_details``)
- Only JSON-safe values survive; other objects become ``"<TypeName>"`` (their ``repr`` could leak).
- Keys are scrubbed recursively through dicts, lists, tuples and sets: a key whose normalised name (lower
  case, letters and digits only) *contains* ``password``, ``passwd``, ``token``, ``secret``,
  ``authorization``, ``credential``, ``apikey``, ``privatekey`` or ``cookie`` has its whole value replaced by
  ``"[REDACTED]"``. Matching is deliberately broad: a harmless key such as ``token_count`` is redacted too.
  String values that look like ``Bearer …``/``Basic …`` credentials, JWTs or Argon2 hashes are redacted even
  under an innocent key. The same patterns are searched for *anywhere* in a string value (whole value
  redacted) and in a **key name** (the key is replaced by ``[REDACTED_KEY]``, so a credential in a key never
  reaches the database, the log or ``_dropped_keys``). Keys that end up with the same name get a stable
  ``#2``, ``#3`` … suffix in sorted order of (name, ``str(key)``, key type name, sanitised value) - never
  ``repr(key)`` - so the result does not depend on insertion order, even for ``1`` and ``"1"``.
  The patterns have no word boundary before ``bearer``/``basic`` (so ``xBearer …`` is caught) and also
  match harmless text such as the key ``basic info``; that over-redaction is accepted.
- Every string is first capped at 2048 characters (a ``…`` marks the cut), every container at 100 items and
  nesting at 8 levels; key names are capped at 64 characters (keys differing only after that collapse).
- Size: the canonical JSON (sorted keys, compact separators, UTF-8) is limited to ``MAX_DETAILS_BYTES``
  (4096). Oversized details are reduced deterministically and **always stay valid JSON**: nothing is ever cut
  in the middle of a string or structure. First every string longer than 256 characters is shortened; if that
  is not enough, top-level keys are kept in sorted order while they fit and the rest are named in
  ``_dropped_keys``. The result carries ``"_truncated": true`` and ``"_original_bytes"``. The same input
  always gives the same output.
"""

from __future__ import annotations

import enum
import ipaddress
import json
import logging
import math
import re
import unicodedata
import uuid
from collections.abc import Callable, Mapping
from datetime import date, datetime
from decimal import Decimal
from typing import Any, Final

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.database import get_sessionmaker
from app.repositories.audit_logs import AuditLogRepository

logger = logging.getLogger("netsentinel.audit")

MAX_DETAILS_BYTES: Final = 4096
REDACTED: Final = "[REDACTED]"
REDACTED_KEY: Final = "[REDACTED_KEY]"
MAX_DEPTH: Final = 8
MAX_ITEMS: Final = 100
MAX_STRING_CHARS: Final = 2048
SHRUNK_STRING_CHARS: Final = 256
MAX_KEY_CHARS: Final = 64
MAX_RESOURCE_TYPE_CHARS: Final = 64
MAX_RESOURCE_ID_CHARS: Final = 256
MAX_USER_AGENT_CHARS: Final = 1024
DEFAULT_LOCK_TIMEOUT_MS: Final = 2000
DEFAULT_STATEMENT_TIMEOUT_MS: Final = 5000

SECRET_KEY_FRAGMENTS: Final = (
    "password",
    "passwd",
    "token",
    "secret",
    "authorization",
    "credential",
    "apikey",
    "privatekey",
    "cookie",
)
_SECRET_VALUE_PATTERNS: Final = (
    re.compile(r"(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]+", re.IGNORECASE),
    re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.?[A-Za-z0-9_-]*"),
    re.compile(r"\$argon2(?:id|i|d)\$\S*"),
)
_NON_ALNUM: Final = re.compile(r"[^a-z0-9]")
_DROPPED_KEYS_LISTED: Final = 20


class AuditOutcome(enum.StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    DENIED = "denied"


class AuditAction(enum.StrEnum):
    """Action names are constants; add new ones here rather than passing free text."""

    AUTH_LOGIN = "auth.login"
    AUTH_REFRESH = "auth.refresh"
    AUTH_LOGOUT = "auth.logout"
    USER_CREATE = "user.create"
    USER_UPDATE = "user.update"
    ALERT_STATUS_CHANGE = "alert.status_change"
    ALERTS_EXPORT = "alerts.export"
    AUTHZ_DENIED = "authz.denied"  # default action for a denied permission check (BC-T6)


SECURITY_ACTION_PREFIXES: Final = ("auth.", "user.")


def is_security_event(action: str, outcome: str) -> bool:
    """Security events log a failed write at ERROR: denials, authentication and user management."""
    known = action in {a.value for a in AuditAction}
    return outcome == AuditOutcome.DENIED or action.startswith(SECURITY_ACTION_PREFIXES) or not known


# ---------------------------------------------------------------------------------------------------
# details: scrubbing and size limit
# ---------------------------------------------------------------------------------------------------


def clean_text(value: str, limit: int) -> str:
    """Remove control characters (NUL would be rejected by JSONB) and lone surrogates, then cap the length."""
    cleaned = "".join(ch for ch in value if unicodedata.category(ch) not in {"Cc", "Cs"})
    return cleaned[:limit]


def is_secret_key(key: object) -> bool:
    normalized = _NON_ALNUM.sub("", str(key).lower())
    return any(fragment in normalized for fragment in SECRET_KEY_FRAGMENTS)


def contains_secret_value(text: str) -> bool:
    """True if the text holds a Bearer/Basic credential, a JWT-like string or an Argon2-looking hash."""
    return any(pattern.search(text) for pattern in _SECRET_VALUE_PATTERNS)


def redact_secret_values(text: str) -> str:
    """Replace each secret-looking span (see ``contains_secret_value``) with ``[REDACTED]``."""
    for pattern in _SECRET_VALUE_PATTERNS:
        text = pattern.sub(REDACTED, text)
    return text


def _safe_string(value: str) -> str:
    cut = value[:MAX_STRING_CHARS]
    cleaned = clean_text(cut, MAX_STRING_CHARS)
    if contains_secret_value(cleaned):
        return REDACTED
    return cleaned + "…" if len(value) > MAX_STRING_CHARS else cleaned


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True, allow_nan=False)


def _size(value: Any) -> int:
    return len(_canonical(value).encode("utf-8"))


def _safe(value: Any, depth: int) -> Any:
    if value is None or isinstance(value, bool | int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, str):
        return _safe_string(value)
    if depth >= MAX_DEPTH:
        return "[max depth]"
    if isinstance(value, Mapping):
        return _safe_mapping(value, depth)
    if isinstance(value, list | tuple):
        items = [_safe(item, depth + 1) for item in value[:MAX_ITEMS]]
        if len(value) > MAX_ITEMS:
            items.append(f"[+{len(value) - MAX_ITEMS} more]")
        return items
    if isinstance(value, set | frozenset):
        ordered = sorted((_safe(item, depth + 1) for item in value), key=_canonical)
        return ordered[:MAX_ITEMS]
    if isinstance(value, enum.Enum):
        return _safe(value.value, depth + 1)
    if isinstance(value, datetime | date):
        return value.isoformat()
    if isinstance(value, uuid.UUID | Decimal):
        return str(value)
    if isinstance(value, bytes | bytearray | memoryview):
        return f"[{len(value)} bytes]"
    return f"<{type(value).__name__}>"  # never repr(): it could contain a secret


def _safe_key(key: object) -> str:
    """A key name that cannot carry a secret: control characters removed, capped, and replaced wholesale by
    ``[REDACTED_KEY]`` if the (uncapped, so a cut cannot hide it) text looks like a credential."""
    scanned = clean_text(str(key), MAX_STRING_CHARS)
    if contains_secret_value(scanned):
        return REDACTED_KEY
    return scanned[:MAX_KEY_CHARS]


def _safe_mapping(value: Mapping[Any, Any], depth: int) -> dict[str, Any]:
    # Deterministic order, independent of insertion order. Ties are broken by data that is safe to use:
    # the sanitised name, the key's str() and its *type name* (never repr()), and finally the already
    # sanitised value. Two entries that still tie have identical names and identical values, so their
    # relative order cannot change the output.
    entries = [
        (
            _safe_key(k),
            str(k),
            type(k).__qualname__,
            _canonical(safe_value := REDACTED if is_secret_key(k) else _safe(v, depth + 1)),
            safe_value,
        )
        for k, v in value.items()
    ]
    entries.sort(key=lambda e: e[:4])
    out: dict[str, Any] = {}
    for name, _text, _type, _canon, safe_value in entries[:MAX_ITEMS]:
        unique, n = name, 1
        while unique in out:  # keys that sanitise to the same name get a stable numeric suffix
            n += 1
            unique = f"{name}#{n}"
        out[unique] = safe_value
    if len(entries) > MAX_ITEMS:
        out["_more_keys"] = len(entries) - MAX_ITEMS
    return out


def _shrink_strings(value: Any) -> Any:
    if isinstance(value, str):
        return value if len(value) <= SHRUNK_STRING_CHARS else value[:SHRUNK_STRING_CHARS] + "…"
    if isinstance(value, dict):
        return {k: _shrink_strings(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_shrink_strings(v) for v in value]
    return value


def sanitize_details(details: object, *, max_bytes: int = MAX_DETAILS_BYTES) -> dict[str, Any] | None:
    """Return JSON-safe, scrubbed details of at most ``max_bytes`` canonical bytes (see module doc)."""
    if details is None:
        return None
    safe = _safe(details, 0)
    clean: dict[str, Any] = safe if isinstance(safe, dict) else {"value": safe}
    clean.pop("_truncated", None)  # callers cannot forge or hide the truncation markers
    clean.pop("_original_bytes", None)
    clean.pop("_dropped_keys", None)
    original = _size(clean)
    if original <= max_bytes:
        return clean

    shrunk = _shrink_strings(clean)
    shrunk_marked = {**shrunk, "_truncated": True, "_original_bytes": original}
    if _size(shrunk_marked) <= max_bytes:
        return shrunk_marked

    kept: dict[str, Any] = {"_truncated": True, "_original_bytes": original}
    dropped: list[str] = []
    for key in sorted(shrunk):
        candidate = {**kept, key: shrunk[key]}
        reserve = 40 + 70 * min(len(dropped) + 1, _DROPPED_KEYS_LISTED)  # room for the dropped-keys note
        if _size(candidate) + reserve <= max_bytes:
            kept = candidate
        else:
            dropped.append(key)
    if dropped:
        listed = dropped[:_DROPPED_KEYS_LISTED]
        kept["_dropped_keys"] = (
            listed if len(dropped) <= _DROPPED_KEYS_LISTED else [*listed, f"+{len(dropped) - len(listed)}"]
        )
        if _size(kept) > max_bytes:  # the note itself does not fit: fall back to a count
            kept.pop("_dropped_keys")
            kept["_dropped_count"] = len(dropped)
    return kept


# ---------------------------------------------------------------------------------------------------
# independent transaction helper (shared with SystemEventService)
# ---------------------------------------------------------------------------------------------------

SessionFactory = Callable[[], Session]


def write_independently(
    session_factory: SessionFactory,
    work: Callable[[Session], object],
    *,
    lock_timeout_ms: int,
    statement_timeout_ms: int,
) -> None:
    """Run ``work`` in a brand-new session and transaction, then commit that transaction only.

    Raises whatever ``work`` or the commit raises, after rolling the new session back and closing it.
    The caller's own session and transaction are never touched.
    """
    session = session_factory()
    try:
        session.execute(
            text(
                "SELECT set_config('lock_timeout', :lock, true), set_config('statement_timeout', :stmt, true)"
            ),
            {"lock": f"{int(lock_timeout_ms)}ms", "stmt": f"{int(statement_timeout_ms)}ms"},
        )
        work(session)
        session.commit()
    except Exception:
        _quietly(session.rollback)
        raise
    finally:
        _quietly(session.close)


def _quietly(action: Callable[[], object]) -> None:
    try:
        action()
    except Exception:  # a broken connection must not turn a handled failure into a new exception
        logger.debug(
            "cleanup of an audit session failed", extra={"cleanup": getattr(action, "__name__", "?")}
        )


def failure_fields(error: BaseException) -> dict[str, Any]:
    """Loggable facts about a failure that cannot contain bound parameters: the class and the SQLSTATE."""
    fields: dict[str, Any] = {"error_type": type(error).__name__}
    sqlstate = getattr(getattr(error, "orig", None), "sqlstate", None)
    if isinstance(sqlstate, str):
        fields["sqlstate"] = sqlstate
    return fields


# ---------------------------------------------------------------------------------------------------
# the service
# ---------------------------------------------------------------------------------------------------


def _clean_client_ip(value: str | None) -> str | None:
    if value is None:
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None  # an invalid address must not make PostgreSQL reject (and lose) the whole row


def _optional_text(value: str | None, limit: int) -> str | None:
    if value is None:
        return None
    cleaned = clean_text(value, limit).strip()
    return cleaned or None


class AuditService:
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
        actor_id: uuid.UUID | None,
        action: AuditAction | str,
        outcome: AuditOutcome | str,
        resource_type: str | None = None,
        resource_id: str | None = None,
        client_ip: str | None = None,
        user_agent: str | None = None,
        details: object = None,
    ) -> bool:
        """Write one audit row in its own transaction. Returns True if it was committed. Never raises."""
        action_text, outcome_text = str(action), str(outcome)
        security = is_security_event(action_text, outcome_text)
        try:
            action_value = AuditAction(action_text).value
            outcome_value = AuditOutcome(outcome_text).value
            values: dict[str, Any] = {
                "actor_id": actor_id,
                "action": action_value,
                "outcome": outcome_value,
                "resource_type": _optional_text(resource_type, MAX_RESOURCE_TYPE_CHARS),
                "resource_id": _optional_text(resource_id, MAX_RESOURCE_ID_CHARS),
                "client_ip": _clean_client_ip(client_ip),
                "user_agent": _optional_text(user_agent, MAX_USER_AGENT_CHARS),
                "details": sanitize_details(details),
            }
        except Exception as error:  # an unknown action or an unusable argument is a programming error
            self._log_failure(security=True, action=action_text, outcome=outcome_text, error=error)
            return False

        try:
            write_independently(
                self._new_session,
                lambda session: AuditLogRepository(session).add(**values),
                lock_timeout_ms=self._lock_timeout_ms,
                statement_timeout_ms=self._statement_timeout_ms,
            )
        except Exception as error:
            self._log_failure(security=security, action=action_value, outcome=outcome_value, error=error)
            return False
        return True

    @staticmethod
    def _log_failure(*, security: bool, action: str, outcome: str, error: BaseException) -> None:
        logger.log(
            logging.ERROR if security else logging.WARNING,
            "audit write failed",
            extra={
                "audit_action": clean_text(action, 64),
                "audit_outcome": clean_text(outcome, 16),
                "security_event": security,
                **failure_fields(error),
            },
        )
