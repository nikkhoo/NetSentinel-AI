"""System-event persistence (BC-T5). Flush only: the caller owns the transaction."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.models.system import SystemEvent


class SystemEventRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def add(
        self,
        *,
        level: str,
        component: str,
        message: str,
        details: dict[str, Any] | None = None,
    ) -> SystemEvent:
        row = SystemEvent(level=level, component=component, message=message, details=details)
        self._session.add(row)
        self._session.flush()
        return row
