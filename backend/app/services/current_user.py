"""Loads the authenticated principal from the database on every request (BC-T6, DECISIONS.md D-024).

The access token carries only the user id, so the user's *current* role and ``is_active`` flag are read here
each time: deactivation and role changes take effect on the next request (F11).

Transaction strategy: ``load`` opens its **own short-lived Session** from the session factory (a separate
connection and transaction), reads, and always closes it. It never touches, commits or rolls back any
caller Session, so work pending in the request's Session cannot be undone by authentication, and no pooled
connection is held for the rest of the request. Consequence (documented, intended): only *committed* data is
visible to authentication. A missing or inactive user gives ``None``. Database errors propagate to the caller.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable

from sqlalchemy.orm import Session

from app.core.database import get_sessionmaker
from app.repositories.users import UserRepository
from app.security.permissions import CurrentUser, permissions_for_role

SessionFactory = Callable[[], Session]


class CurrentUserService:
    def __init__(self, session_factory: SessionFactory | None = None) -> None:
        self._session_factory = session_factory

    def _new_session(self) -> Session:
        factory = self._session_factory or get_sessionmaker()
        return factory()

    def load(self, user_id: uuid.UUID) -> CurrentUser | None:
        session = self._new_session()
        try:
            user = UserRepository(session).get_by_id(user_id)
            if user is None or not user.is_active:
                return None
            role = user.role.name
            return CurrentUser(
                id=user.id,
                username=user.username,
                role=role,
                permissions=permissions_for_role(role),
                must_change_password=bool(user.must_change_password),
            )
        finally:
            session.close()
