"""FastAPI application factory."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware

from app import __version__
from app.api.v1.router import api_router
from app.core.body_limit import JSONBodyLimitMiddleware
from app.core.config import Settings, get_settings
from app.core.errors import register_exception_handlers
from app.core.logging import configure_logging
from app.core.middleware import RequestContextMiddleware
from app.core.ratelimit import install_rate_limiting
from app.security.capacity import configure_limiter
from app.security.passwords import warm_up_dummy_verification

logger = logging.getLogger(__name__)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level, settings.log_json)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        logger.info(
            "starting",
            extra={
                "environment": settings.environment,
                "version": __version__,
                "live_capture_enabled": settings.live_capture_enabled,
            },
        )
        configure_limiter(
            settings.argon2_max_concurrency,
            settings.argon2_max_waiting,
            settings.argon2_acquire_timeout_seconds,
        )
        try:
            # Before requests are accepted: generate the dummy hash and spend one real verification (F3).
            await run_in_threadpool(warm_up_dummy_verification)
        except Exception as exc:
            # Only the class is logged (never a password, hash or message); startup must not continue
            # without the unknown-user timing control.
            logger.error("dummy password verification warm-up failed: %s", type(exc).__name__)
            raise
        yield
        logger.info("stopped")

    docs = settings.api_docs_enabled
    app = FastAPI(
        title="NetSentinel AI API",
        version=__version__,
        description="AI-powered network intrusion detection and threat monitoring platform.",
        docs_url="/api/v1/docs" if docs else None,
        redoc_url=None,
        openapi_url="/api/v1/openapi.json" if docs else None,
        lifespan=lifespan,
    )
    # Added first = innermost: request-id/security headers (added next) wrap the 413 responses it produces.
    app.add_middleware(JSONBodyLimitMiddleware, max_bytes=settings.max_json_body_bytes)
    app.add_middleware(RequestContextMiddleware)
    if settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_origins,
            allow_credentials=True,
            allow_methods=["GET", "POST", "PATCH", "DELETE"],
            allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
        )
    app.state.settings = settings  # request-time code reads app-specific secrets from here, not a global
    register_exception_handlers(app)
    install_rate_limiting(app, settings)
    app.include_router(api_router)
    return app
