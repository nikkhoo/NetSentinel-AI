"""Request-id, request logging and baseline security headers."""

from __future__ import annotations

import logging
import re
import time
import uuid

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response

from app.core.errors import problem_response
from app.core.logging import request_id_var

logger = logging.getLogger("app.request")
_SAFE_REQUEST_ID = re.compile(
    r"[A-Za-z0-9._-]{8,64}"
)  # used with fullmatch: `$` would accept a trailing newline

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
}


class RequestContextMiddleware(BaseHTTPMiddleware):
    """Assigns/validates X-Request-ID, logs each request, adds security headers."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        incoming = request.headers.get("x-request-id", "")
        request_id = incoming if _SAFE_REQUEST_ID.fullmatch(incoming) else uuid.uuid4().hex
        token = request_id_var.set(request_id)
        started = time.perf_counter()
        try:
            try:
                response = await call_next(request)
            except Exception:
                # Answer here, inside the middleware, so the 500 still carries the request id and the security
                # headers and is logged like every other request. (Starlette's own handler for Exception runs
                # outside this middleware and would return a bare response with `request_id: null`.)
                logger.exception("unhandled exception", extra={"path": request.url.path})
                response = problem_response(request, 500, "Internal server error")
        finally:
            request_id_var.reset(token)
        elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
        response.headers["X-Request-ID"] = request_id
        for name, value in SECURITY_HEADERS.items():
            # Swagger UI (dev only) needs scripts/styles, so the strict CSP skips the docs page.
            if name == "Content-Security-Policy" and request.url.path.startswith("/api/v1/docs"):
                continue
            response.headers.setdefault(name, value)
        logger.info(
            "request",
            extra={
                "request_id": request_id,
                "method": request.method,
                "path": request.url.path,
                "status": response.status_code,
                "duration_ms": elapsed_ms,
            },
        )
        return response
