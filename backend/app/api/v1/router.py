"""Aggregates all v1 routers, secure by default (BC-T6, DECISIONS.md D-027).

Three routers, and the router decides the default:

- ``public_router``: intentionally unauthenticated operations only (health, readiness; later login and
  refresh). Every route here must also carry ``openapi_extra=PUBLIC`` and be on the allow-list in
  ``tests/test_route_table.py``.
- ``protected_router``: every other router is included here, so it inherits ``get_current_user``.
  Routes then add ``require_permission(...)`` for authorisation.
- ``self_service_router``: authenticated routes a user who must change their password may still call
  (``/auth/me``, ``/auth/change-password``, ``/auth/logout``). Nothing is registered yet.
"""

from fastapi import APIRouter, Depends

from app.api.auth_deps import get_current_user, get_current_user_allow_password_change
from app.api.v1 import system

public_router = APIRouter()
public_router.include_router(system.router)

protected_router = APIRouter(dependencies=[Depends(get_current_user)])
self_service_router = APIRouter(dependencies=[Depends(get_current_user_allow_password_change)])

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(public_router)
api_router.include_router(protected_router)
api_router.include_router(self_service_router)
