"""Refresh-token persistence (BC-T4, DECISIONS.md D-030, D-024).

Rules for this module:
- It stores and looks up **SHA-256 hex digests only** and refuses anything else; a raw token never
  reaches the database or a log line.
- It **flushes but never commits**; services own the transaction.
- State changes that must not race are single conditional ``UPDATE … WHERE revoked_at IS NULL`` statements.
  Of two concurrent rotations of the same token exactly one succeeds; the other is reported as REUSED.
  What to do on reuse (revoke the family, audit it) is BC-T7 policy, not decided here.
- ``user_agent`` is untrusted client input: control characters are removed and it is cut to 1024 characters.
"""

from __future__ import annotations

import re
import unicodedata
import uuid
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Final

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.models.auth import USER_AGENT_MAX_LENGTH, RefreshToken

_TOKEN_HASH: Final = re.compile(r"[0-9a-f]{64}")


class RotationStatus(StrEnum):
    ROTATED = "rotated"
    REUSED = "reused"  # the token was already revoked (or lost a concurrent rotation)
    EXPIRED = "expired"
    NOT_FOUND = "not_found"


@dataclass(frozen=True, slots=True)
class RotationResult:
    status: RotationStatus
    user_id: uuid.UUID | None = None
    family_id: uuid.UUID | None = None
    new_token: RefreshToken | None = None


def sanitize_user_agent(value: str | None) -> str | None:
    """Drop control characters (including NUL) and lone surrogates, cut to 1024 characters; blank -> None."""
    if value is None:
        return None
    cleaned = "".join(ch for ch in value if unicodedata.category(ch) not in {"Cc", "Cs"})
    cleaned = cleaned.strip()[:USER_AGENT_MAX_LENGTH]
    return cleaned or None


def _require_token_hash(value: str) -> str:
    if not isinstance(value, str) or not _TOKEN_HASH.fullmatch(value):
        raise ValueError("token_hash must be a 64-character lower-case hex SHA-256 digest")
    return value


def _require_aware(value: datetime, name: str) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{name} must be timezone-aware")
    return value


class RefreshTokenRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def insert(
        self,
        *,
        user_id: uuid.UUID,
        token_hash: str,
        family_id: uuid.UUID,
        expires_at: datetime,
        user_agent: str | None = None,
    ) -> RefreshToken:
        token = RefreshToken(
            user_id=user_id,
            token_hash=_require_token_hash(token_hash),
            family_id=family_id,
            expires_at=_require_aware(expires_at, "expires_at"),
            user_agent=sanitize_user_agent(user_agent),
        )
        with self._session.begin_nested():  # a duplicate leaves the outer transaction usable
            self._session.add(token)
            self._session.flush()
        self._session.refresh(token)
        return token

    def get_by_hash(self, token_hash: str) -> RefreshToken | None:
        """A malformed digest matches nothing (it is not an error)."""
        if not isinstance(token_hash, str) or not _TOKEN_HASH.fullmatch(token_hash):
            return None
        return self._session.execute(
            select(RefreshToken).where(RefreshToken.token_hash == token_hash)
        ).scalar_one_or_none()

    # ---- revocation (each is one conditional UPDATE) ----------------------------------------------
    def revoke(self, token_id: uuid.UUID, *, now: datetime) -> bool:
        """Revoke one token; True only for the caller that actually changed it."""
        _require_aware(now, "now")
        revoked = self._session.execute(
            update(RefreshToken)
            .where(RefreshToken.id == token_id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=now)
            .returning(RefreshToken.id)
            .execution_options(synchronize_session="fetch")
        ).scalar_one_or_none()
        return revoked is not None

    def revoke_family(self, family_id: uuid.UUID, *, now: datetime) -> int:
        """Revoke every still-active token of a family; returns how many were revoked."""
        _require_aware(now, "now")
        rows = self._session.execute(
            update(RefreshToken)
            .where(RefreshToken.family_id == family_id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=now)
            .returning(RefreshToken.id)
            .execution_options(synchronize_session="fetch")
        ).all()
        return len(rows)

    def revoke_all_for_user(self, user_id: uuid.UUID, *, now: datetime) -> int:
        """Revoke every still-active token of a user (logout everywhere, password reset)."""
        _require_aware(now, "now")
        rows = self._session.execute(
            update(RefreshToken)
            .where(RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=now)
            .returning(RefreshToken.id)
            .execution_options(synchronize_session="fetch")
        ).all()
        return len(rows)

    # ---- atomic rotation ---------------------------------------------------------------------------
    def rotate(
        self,
        *,
        token_hash: str,
        new_token_hash: str,
        new_expires_at: datetime,
        now: datetime,
        user_agent: str | None = None,
    ) -> RotationResult:
        """Revoke ``token_hash`` and issue its successor in the same family, atomically.

        The old token is claimed by ``UPDATE … WHERE token_hash = :h AND revoked_at IS NULL AND
        expires_at > :now``. A concurrent rotation of the same token blocks on that row lock and, once the
        winner commits, matches no row: it is classified REUSED and nothing is inserted. The caller
        commits (or rolls back) the surrounding transaction.

        **All or nothing, even if the caller swallows an error:** the claim, the successor insert and the
        ``replaced_by`` link run inside one SAVEPOINT owned by this method. If anything raises after the
        mutation starts (a duplicate successor hash, a failed link, a database error), the savepoint is
        rolled back, so the old token is active again and no successor exists; the exception then
        propagates. A caller that catches it and commits the outer transaction therefore cannot persist a
        revocation without a successor. This method never commits or rolls back the caller's own
        transaction, and it writes nothing for NOT_FOUND, REUSED and EXPIRED.
        """
        old_hash = _require_token_hash(token_hash)
        new_hash = _require_token_hash(new_token_hash)
        _require_aware(now, "now")
        if new_hash == old_hash:
            raise ValueError("the new token hash must differ from the old one")
        if _require_aware(new_expires_at, "new_expires_at") <= now:
            raise ValueError("new_expires_at must be in the future")

        with self._session.begin_nested():  # SAVEPOINT: the whole rotation succeeds or leaves no trace
            claimed = self._session.execute(
                update(RefreshToken)
                .where(
                    RefreshToken.token_hash == old_hash,
                    RefreshToken.revoked_at.is_(None),
                    RefreshToken.expires_at > now,
                )
                .values(revoked_at=now)
                .returning(RefreshToken.id, RefreshToken.user_id, RefreshToken.family_id)
                .execution_options(synchronize_session="fetch")
            ).one_or_none()

            if claimed is not None:
                successor = self.insert(
                    user_id=claimed.user_id,
                    token_hash=new_hash,
                    family_id=claimed.family_id,
                    expires_at=new_expires_at,
                    user_agent=user_agent,
                )
                self._session.execute(
                    update(RefreshToken)
                    .where(RefreshToken.id == claimed.id)
                    .values(replaced_by=successor.id)
                    .execution_options(synchronize_session="fetch")
                )

        if claimed is None:
            existing = self._session.execute(
                select(RefreshToken.user_id, RefreshToken.family_id, RefreshToken.revoked_at).where(
                    RefreshToken.token_hash == old_hash
                )
            ).one_or_none()
            if existing is None:
                return RotationResult(RotationStatus.NOT_FOUND)
            status = RotationStatus.REUSED if existing.revoked_at is not None else RotationStatus.EXPIRED
            return RotationResult(status, existing.user_id, existing.family_id)

        return RotationResult(RotationStatus.ROTATED, claimed.user_id, claimed.family_id, successor)
