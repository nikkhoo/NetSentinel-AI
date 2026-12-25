"""Audit-log persistence (BC-T5). Flush only: the caller (AuditService) owns the transaction.

The service writes through its own independent session so that an audit row survives the rollback of the
business transaction (plan finding F12). This repository neither commits nor rolls back, and it does not
sanitise anything: scrubbing and size limits are the service's job, the CHECK constraints are the backstop.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.models.system import AuditLog


class AuditLogRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def add(
        self,
        *,
        actor_id: uuid.UUID | None,
        action: str,
        outcome: str,
        resource_type: str | None = None,
        resource_id: str | None = None,
        client_ip: str | None = None,
        user_agent: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> AuditLog:
        row = AuditLog(
            actor_id=actor_id,
            action=action,
            outcome=outcome,
            resource_type=resource_type,
            resource_id=resource_id,
            client_ip=client_ip,
            user_agent=user_agent,
            details=details,
        )
        self._session.add(row)
        self._session.flush()  # assigns id and created_at; the transaction stays with the caller
        return row
