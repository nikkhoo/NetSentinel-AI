"""RFC 7807 problem+json error responses. Internal details are never leaked to clients."""

from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.logging import request_id_var
from app.security.capacity import Argon2CapacityError

logger = logging.getLogger(__name__)
PROBLEM_JSON = "application/problem+json"


def problem_response(
    request: Request,
    status: int,
    title: str,
    detail: str | None = None,
    extra: dict[str, Any] | None = None,
    headers: Mapping[str, str] | None = None,
) -> JSONResponse:
    body: dict[str, Any] = {
        "type": "about:blank",
        "title": title,
        "status": status,
        "instance": request.url.path,
        "request_id": request_id_var.get(),
    }
    if detail:
        body["detail"] = detail
    if extra:
        body.update(extra)
    return JSONResponse(body, status_code=status, media_type=PROBLEM_JSON, headers=headers)


async def _http_exception(request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, StarletteHTTPException)
    detail = exc.detail if isinstance(exc.detail, str) else None
    return problem_response(request, exc.status_code, _title(exc.status_code), detail, headers=exc.headers)


async def _validation_error(request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, RequestValidationError)
    errors = [
        {"loc": [str(part) for part in err["loc"]], "msg": err["msg"], "type": err["type"]}
        for err in exc.errors()
    ]
    return problem_response(request, 422, "Validation error", "Request validation failed", {"errors": errors})


async def _argon2_capacity(request: Request, exc: Exception) -> JSONResponse:
    """503 + Retry-After when Argon2 capacity is exhausted (F5). Identical for any account, known or not."""
    assert isinstance(exc, Argon2CapacityError)
    logger.warning("argon2 capacity exhausted", extra={"path": request.url.path})
    return problem_response(
        request,
        503,
        _title(503),
        "The server is busy. Please retry shortly.",
        headers={"Retry-After": str(exc.retry_after_seconds)},
    )


async def _unhandled(request: Request, exc: Exception) -> JSONResponse:
    logger.exception("unhandled exception", extra={"path": request.url.path})
    return problem_response(request, 500, "Internal server error")


def _title(status: int) -> str:
    return {
        400: "Bad request",
        401: "Unauthorized",
        403: "Forbidden",
        404: "Not found",
        405: "Method not allowed",
        409: "Conflict",
        413: "Payload too large",
        429: "Too many requests",
        503: "Service unavailable",
    }.get(status, "Error")


def register_exception_handlers(app: FastAPI) -> None:
    app.add_exception_handler(StarletteHTTPException, _http_exception)
    app.add_exception_handler(RequestValidationError, _validation_error)
    app.add_exception_handler(Argon2CapacityError, _argon2_capacity)
    app.add_exception_handler(Exception, _unhandled)
