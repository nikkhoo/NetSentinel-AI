"""Authentication and authorisation dependencies (BC-T6; DECISIONS.md D-024, D-027).

Flow of ``get_current_user``:
1. Bearer credentials are read **only** from the ``Authorization`` header (never a cookie or query string).
2. The token is verified with the existing ``decode_access_token`` and the app's own secret
   (``request.app.state.settings``). Only the ``sub`` claim is used; any role/permission claim is ignored.
3. The user and role are loaded from PostgreSQL on **every** request (``CurrentUserService``, own short
   Session), so deactivation and role changes apply on the next request.
4. Every authentication failure (missing, malformed, wrong scheme, bad signature, expired, unknown or inactive
   user) yields the identical 401 with ``WWW-Authenticate: Bearer``; no cause is revealed.
5. A database failure is a 503 (fail closed, no detail); it never authenticates.
6. ``must_change_password`` users get 403 ``password_change_required`` unless the route uses
   ``get_current_user_allow_password_change`` (which skips only that gate, never authentication).

``require_permission`` adds the RBAC check; a denial writes an audit row through the independent BC-T5
``AuditService`` and always ends in 403, even if the audit write fails. 401s and the password-change 403 are
deliberately not audited (an unauthenticated audit write per request would be a write amplifier).
Nothing here logs tokens, headers or credentials.

``PUBLIC`` marks a route as intentionally unauthenticated; ``tests/test_route_table.py`` checks every marked
route against an independent literal allow-list.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Annotated, Any, Final

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.exc import SQLAlchemyError

from app.api.deps import ClientIpDep
from app.security.permissions import CurrentUser, Permission
from app.security.tokens import InvalidAccessTokenError, decode_access_token
from app.services.audit import AuditAction, AuditOutcome, AuditService, failure_fields
from app.services.current_user import CurrentUserService

logger = logging.getLogger("netsentinel.auth")

PUBLIC_MARKER: Final = "x-ns-public"
# Spread into ``openapi_extra`` of the few intentionally public operations. Never mutate it.
PUBLIC: Final[dict[str, Any]] = {PUBLIC_MARKER: True}

bearer_scheme = HTTPBearer(auto_error=False)

_UNAUTHORIZED_DETAIL: Final = "Not authenticated"
_FORBIDDEN_DETAIL: Final = "Insufficient permissions"
PASSWORD_CHANGE_REQUIRED: Final = "password_change_required"  # noqa: S105 - an error code, not a secret


def _unauthorized() -> HTTPException:
    return HTTPException(401, _UNAUTHORIZED_DETAIL, headers={"WWW-Authenticate": "Bearer"})


def _unavailable() -> HTTPException:
    return HTTPException(503, "Service unavailable")


def get_current_user_service() -> CurrentUserService:
    return CurrentUserService()


def get_audit_service() -> AuditService:
    return AuditService()


def _authenticate(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None,
    service: CurrentUserService,
) -> CurrentUser:
    if credentials is None or not credentials.credentials:
        raise _unauthorized()
    settings = getattr(request.app.state, "settings", None)
    if settings is None:  # app not built by create_app: refuse rather than guess a key
        logger.error("application settings missing from app.state")
        raise _unavailable()
    try:
        claims = decode_access_token(credentials.credentials, secret_key=settings.secret_key)
    except InvalidAccessTokenError:  # includes ExpiredAccessTokenError; same response for every cause
        raise _unauthorized() from None
    except ValueError:  # secret key shorter than the minimum: a configuration fault, never a pass
        logger.error("access token verification is misconfigured")
        raise _unavailable() from None
    try:
        user = service.load(claims.sub)
    except SQLAlchemyError as error:
        logger.error("user lookup failed during authentication", extra=failure_fields(error))
        raise _unavailable() from None
    if user is None:
        raise _unauthorized()
    return user


def get_current_user(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    service: Annotated[CurrentUserService, Depends(get_current_user_service)],
) -> CurrentUser:
    user = _authenticate(request, credentials, service)
    if user.must_change_password:
        raise HTTPException(403, PASSWORD_CHANGE_REQUIRED)
    return user


def get_current_user_allow_password_change(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    service: Annotated[CurrentUserService, Depends(get_current_user_service)],
) -> CurrentUser:
    """Authenticates exactly like ``get_current_user`` but skips the must-change-password restriction."""
    return _authenticate(request, credentials, service)


CurrentUserDep = Annotated[CurrentUser, Depends(get_current_user)]


def _route_template(request: Request) -> str:
    path = getattr(request.scope.get("route"), "path", None)
    return path if isinstance(path, str) else "unknown"


def require_permission(
    permission: Permission, *, audit_action: AuditAction | None = None
) -> Callable[..., CurrentUser]:
    """Build a dependency that requires ``permission`` (and authentication). Denials are audited.

    ``audit_action`` must be a real ``AuditAction`` member (default ``AuditAction.AUTHZ_DENIED``); anything
    else is a programming error and is rejected when the route is declared, not at request time.
    """
    required = Permission(permission)
    if audit_action is not None and not isinstance(audit_action, AuditAction):
        raise TypeError("audit_action must be an AuditAction member")
    action = audit_action or AuditAction.AUTHZ_DENIED

    def dependency(
        request: Request,
        user: CurrentUserDep,
        audit: Annotated[AuditService, Depends(get_audit_service)],
        client_ip: ClientIpDep,
    ) -> CurrentUser:
        if required in user.permissions:
            return user
        try:
            audit.record(
                actor_id=user.id,
                action=action,
                outcome=AuditOutcome.DENIED,
                client_ip=client_ip,
                user_agent=request.headers.get("user-agent"),
                details={
                    "required_permission": required.value,
                    "role": user.role,
                    "method": request.method,
                    "route": _route_template(request),
                },
            )
        except Exception as error:  # record() never raises; a replacement service might. Still a 403.
            logger.error("audit of a denied request failed", extra=failure_fields(error))
        raise HTTPException(403, _FORBIDDEN_DETAIL)

    return dependency
