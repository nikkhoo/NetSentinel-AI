"""System endpoints: liveness and readiness. See docs/architecture/04-api-contracts.md."""

from __future__ import annotations

import logging
from typing import Literal

from fastapi import APIRouter, Depends, Response
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.orm import Session

from app import __version__
from app.api.auth_deps import PUBLIC
from app.core.database import get_db
from app.core.migrations import code_head_revisions, database_revisions

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/system", tags=["system"])


class HealthResponse(BaseModel):
    status: Literal["ok"]
    version: str


class ReadyCheck(BaseModel):
    database: Literal["ok", "unreachable"]
    migrations: Literal["ok", "behind", "unknown"]


class ReadyResponse(BaseModel):
    status: Literal["ready", "not_ready"]
    checks: ReadyCheck


@router.get(
    "/health", response_model=HealthResponse, summary="Liveness (no dependencies)", openapi_extra=PUBLIC
)
def health() -> HealthResponse:
    return HealthResponse(status="ok", version=__version__)


@router.get(
    "/ready",
    response_model=ReadyResponse,
    summary="Readiness: database reachable and migrations at head",
    responses={503: {"model": ReadyResponse}},
    openapi_extra=PUBLIC,
)
def ready(response: Response, db: Session = Depends(get_db)) -> ReadyResponse:  # noqa: B008
    database: Literal["ok", "unreachable"] = "ok"
    migrations: Literal["ok", "behind", "unknown"] = "unknown"
    try:
        db.execute(text("SELECT 1"))
        current = database_revisions(db.connection())
        migrations = "ok" if current == code_head_revisions() else "behind"
    except Exception:
        # Details go to the log, never to the client.
        logger.exception("readiness check failed")
        database = "unreachable"
    is_ready = database == "ok" and migrations == "ok"
    if not is_ready:
        response.status_code = 503
    return ReadyResponse(
        status="ready" if is_ready else "not_ready",
        checks=ReadyCheck(database=database, migrations=migrations),
    )
