"""Rate limiting on top of slowapi (already a dependency since BC-T1; no new package).

The limiter is module-level because slowapi route decorators bind to a limiter at import time. Storage is
in memory: counters are per process and reset on restart (documented limitation, DECISIONS.md D-024).
The key is the client IP resolved under D-028, so behind a trusted proxy users are not throttled together.
Routes opt in with `@limiter.limit("5/minute")` and must take a `request: Request` parameter.
"""

from __future__ import annotations

import logging
import math
import time

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded

from app.core.client_ip import client_ip_from_request, parse_trusted_proxies
from app.core.config import Settings
from app.core.errors import problem_response

logger = logging.getLogger(__name__)


def rate_limit_key(request: Request) -> str:
    return client_ip_from_request(request) or "unknown"


limiter = Limiter(key_func=rate_limit_key, headers_enabled=False, storage_uri="memory://")


def _retry_after_seconds(exc: RateLimitExceeded, request: Request) -> int | None:
    """Seconds until the window resets, or None when it cannot be determined."""
    state = getattr(request.state, "view_rate_limit", None)
    try:
        if state is None or exc.limit is None:
            return None
        item, identifiers = state
        reset_at, _remaining = limiter.limiter.get_window_stats(item, *identifiers)
        return max(1, math.ceil(reset_at - time.time()))
    except Exception:
        logger.warning("could not compute Retry-After", exc_info=True)
        return None


async def rate_limit_exceeded_handler(request: Request, exc: Exception) -> JSONResponse:
    """RFC 7807 429. The limit description and the limiter key are deliberately not echoed."""
    assert isinstance(exc, RateLimitExceeded)
    retry_after = _retry_after_seconds(exc, request)
    headers = {"Retry-After": str(retry_after)} if retry_after is not None else None
    return problem_response(
        request, 429, "Too many requests", "Rate limit exceeded; retry later", headers=headers
    )


def install_rate_limiting(app: FastAPI, settings: Settings) -> None:
    app.state.limiter = limiter
    app.state.trusted_proxies = parse_trusted_proxies(settings.trusted_proxy_cidrs)
    # RateLimitExceeded is an HTTPException subclass: register it explicitly so the generic HTTP handler
    # (which would echo the limit description) is not used.
    app.add_exception_handler(RateLimitExceeded, rate_limit_exceeded_handler)
