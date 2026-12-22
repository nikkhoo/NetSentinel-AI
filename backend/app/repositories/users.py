"""User persistence (BC-T4, DECISIONS.md D-030).

Rules for this module:
- It **flushes but never commits**; services own the transaction (the BC-T5 audit writer keeps its own).
- Every statement is built with SQLAlchemy expressions and bound parameters; sorting is allow-listed.
- Usernames are case-insensitive: lower-cased (NFC) on write and compared with PostgreSQL ``lower()``.
- Lookups compare ``lower(column) = lower(:value)`` so they use the unique ``lower(...)`` indexes.
- It never logs or echoes a password hash, and it refuses a value that is not an Argon2id string.
"""

from __future__ import annotations

import unicodedata
import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Final

from sqlalchemy import ColumnElement, SQLColumnExpression, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, joinedload

from app.models.auth import Role, User
from app.schemas.common import MAX_PAGE, MAX_PAGE_SIZE

ARGON2ID_PREFIX: Final = "$argon2id$"
MAX_SEARCH_LENGTH: Final = 100
_ESCAPE: Final = "\\"


class _Unset(StrEnum):
    UNSET = "unset"


UNSET: Final = _Unset.UNSET


class DuplicateUserError(Exception):
    """A unique constraint rejected the write. ``field`` is ``"username"`` or ``"email"``."""

    def __init__(self, field: str) -> None:
        super().__init__(f"duplicate {field}")
        self.field = field


class SortField(StrEnum):
    USERNAME = "username"
    EMAIL = "email"
    CREATED_AT = "created_at"
    LAST_LOGIN_AT = "last_login_at"


_SORT_COLUMNS: Final[dict[SortField, SQLColumnExpression[Any]]] = {
    SortField.USERNAME: func.lower(User.username),
    SortField.EMAIL: func.lower(User.email),
    SortField.CREATED_AT: User.created_at,
    SortField.LAST_LOGIN_AT: User.last_login_at,
}


@dataclass(frozen=True, slots=True)
class UserFilters:
    role: str | None = None
    is_active: bool | None = None
    search: str | None = None


@dataclass(frozen=True, slots=True)
class UserPageResult:
    items: list[User]
    total: int


def normalize_username(value: str) -> str:
    normalized = unicodedata.normalize("NFC", value).lower()
    if not normalized.strip():
        raise ValueError("username must not be empty")
    return normalized


def normalize_email(value: str) -> str:
    """Trim only: the case is preserved (uniqueness is on ``lower(email)``)."""
    normalized = unicodedata.normalize("NFC", value).strip()
    if not normalized:
        raise ValueError("email must not be empty")
    return normalized


def escape_like(value: str) -> str:
    """Escape LIKE wildcards so user input is matched literally."""
    return value.replace(_ESCAPE, _ESCAPE * 2).replace("%", _ESCAPE + "%").replace("_", _ESCAPE + "_")


def _require_argon2id(password_hash: str) -> str:
    if not password_hash.startswith(ARGON2ID_PREFIX):
        raise ValueError("password_hash must be an Argon2id hash string")
    return password_hash


def _duplicate_field(error: IntegrityError) -> str | None:
    constraint = getattr(getattr(error.orig, "diag", None), "constraint_name", None)
    if constraint in {"uq_users_username_lower", "uq_users_username"}:
        return "username"
    if constraint == "uq_users_email_lower":
        return "email"
    return None


class UserRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    # ---- lookups -----------------------------------------------------------------------------------
    def get_by_id(self, user_id: uuid.UUID) -> User | None:
        return self._session.execute(
            select(User).options(joinedload(User.role)).where(User.id == user_id)
        ).scalar_one_or_none()

    def get_by_username(self, username: str) -> User | None:
        """Case-insensitive; an empty or blank value matches nobody (it is not an error)."""
        try:
            wanted = normalize_username(username)
        except ValueError:
            return None
        return self._session.execute(
            select(User).options(joinedload(User.role)).where(func.lower(User.username) == func.lower(wanted))
        ).scalar_one_or_none()

    def get_by_email(self, email: str) -> User | None:
        """Case-insensitive; an empty or blank value matches nobody (it is not an error)."""
        try:
            wanted = normalize_email(email)
        except ValueError:
            return None
        return self._session.execute(
            select(User).options(joinedload(User.role)).where(func.lower(User.email) == func.lower(wanted))
        ).scalar_one_or_none()

    # ---- writes (flush only) -----------------------------------------------------------------------
    def create(
        self,
        *,
        username: str,
        email: str,
        password_hash: str,
        role_id: int,
        is_active: bool = True,
        must_change_password: bool = False,
    ) -> User:
        user = User(
            username=normalize_username(username),
            email=normalize_email(email),
            password_hash=_require_argon2id(password_hash),
            role_id=role_id,
            is_active=is_active,
            must_change_password=must_change_password,
        )
        self._flush_unique(user)
        return user

    def update(
        self,
        user: User,
        *,
        username: str | _Unset = UNSET,
        email: str | _Unset = UNSET,
        password_hash: str | _Unset = UNSET,
        role_id: int | _Unset = UNSET,
        is_active: bool | _Unset = UNSET,
        must_change_password: bool | _Unset = UNSET,
    ) -> User:
        if not isinstance(username, _Unset):
            user.username = normalize_username(username)
        if not isinstance(email, _Unset):
            user.email = normalize_email(email)
        if not isinstance(password_hash, _Unset):
            user.password_hash = _require_argon2id(password_hash)
        if not isinstance(role_id, _Unset):
            user.role_id = role_id
        if not isinstance(is_active, _Unset):
            user.is_active = is_active
        if not isinstance(must_change_password, _Unset):
            user.must_change_password = must_change_password
        self._flush_unique(user)
        return user

    def _flush_unique(self, user: User) -> None:
        """Flush inside a savepoint so a duplicate leaves the session usable."""
        try:
            with self._session.begin_nested():
                self._session.add(user)
                self._session.flush()
        except IntegrityError as error:
            field = _duplicate_field(error)
            if field is None:
                raise
            raise DuplicateUserError(field) from None
        self._session.refresh(user)

    # ---- list --------------------------------------------------------------------------------------
    def list_users(
        self,
        filters: UserFilters | None = None,
        *,
        sort: SortField = SortField.USERNAME,
        descending: bool = False,
        limit: int = 50,
        offset: int = 0,
    ) -> UserPageResult:
        if not 1 <= limit <= MAX_PAGE_SIZE:
            raise ValueError(f"limit must be between 1 and {MAX_PAGE_SIZE}")
        if not 0 <= offset <= MAX_PAGE * MAX_PAGE_SIZE:
            raise ValueError("offset out of range")
        if sort not in _SORT_COLUMNS:
            raise ValueError("unsupported sort field")
        conditions = self._conditions(filters or UserFilters())
        count_stmt = select(func.count(User.id))
        page_stmt = select(User).options(joinedload(User.role))
        for condition in conditions:
            count_stmt = count_stmt.where(condition)
            page_stmt = page_stmt.where(condition)
        total = self._session.execute(count_stmt).scalar_one()
        column = _SORT_COLUMNS[sort]
        ordering = column.desc().nulls_last() if descending else column.asc().nulls_last()
        # the id tie-break makes the page order deterministic
        page_stmt = page_stmt.order_by(ordering, User.id).limit(limit).offset(offset)
        items = [*self._session.execute(page_stmt).unique().scalars()]
        return UserPageResult(items=items, total=total)

    @staticmethod
    def _conditions(filters: UserFilters) -> list[ColumnElement[bool]]:
        conditions: list[ColumnElement[bool]] = []
        if filters.role is not None:
            conditions.append(User.role.has(Role.name == filters.role))
        if filters.is_active is not None:
            conditions.append(User.is_active.is_(filters.is_active))
        if filters.search is not None:
            if len(filters.search) > MAX_SEARCH_LENGTH:
                raise ValueError(f"search must be at most {MAX_SEARCH_LENGTH} characters")
            pattern = f"%{escape_like(filters.search)}%"
            conditions.append(
                User.username.ilike(pattern, escape=_ESCAPE) | User.email.ilike(pattern, escape=_ESCAPE)
            )
        return conditions

    # ---- login counters (policy lives in BC-T7) ---------------------------------------------------
    def record_failed_login(self, user_id: uuid.UUID) -> int | None:
        """Atomically add one to ``failed_login_count``; returns the new value, or None if no such user."""
        return self._session.execute(
            update(User)
            .where(User.id == user_id)
            .values(failed_login_count=User.failed_login_count + 1, updated_at=User.updated_at)
            .returning(User.failed_login_count)
            .execution_options(synchronize_session="fetch")
        ).scalar_one_or_none()

    def reset_failed_logins(self, user_id: uuid.UUID) -> bool:
        """Atomically set ``failed_login_count`` to 0; True if the user exists."""
        found = self._session.execute(
            update(User)
            .where(User.id == user_id)
            .values(failed_login_count=0, updated_at=User.updated_at)
            .returning(User.id)
            .execution_options(synchronize_session="fetch")
        ).scalar_one_or_none()
        return found is not None

    # ---- row locks for the last-admin rule (BC-T9) -------------------------------------------------
    def lock_users(self, user_ids: Iterable[uuid.UUID], *, nowait: bool = False) -> list[User]:
        """``SELECT … FOR UPDATE`` the given users in ascending id order (deterministic, deadlock-safe)."""
        ids = sorted(set(user_ids))
        if not ids:
            return []
        stmt = select(User).where(User.id.in_(ids)).order_by(User.id).with_for_update(of=User, nowait=nowait)
        return [*self._session.execute(stmt).scalars()]

    def lock_admins(self, *, active_only: bool = True, nowait: bool = False) -> list[User]:
        """Lock every (active) administrator, ascending by id; callers count the result for the rule."""
        stmt = select(User).where(User.role.has(Role.name == "admin"))
        if active_only:
            stmt = stmt.where(User.is_active.is_(True))
        stmt = stmt.order_by(User.id).with_for_update(of=User, nowait=nowait)
        return [*self._session.execute(stmt).scalars()]
