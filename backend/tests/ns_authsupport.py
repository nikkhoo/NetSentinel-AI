"""Helpers for BC-T6 tests: users, tokens and a probe app with protected routes (imported by name)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from app.api.auth_deps import (
    PUBLIC,
    get_current_user,
    get_current_user_allow_password_change,
    require_permission,
)
from app.main import create_app
from app.models.auth import Role
from app.repositories.users import UserRepository
from app.security.permissions import CurrentUser, Permission
from app.security.tokens import create_access_token
from app.services.audit import AuditAction
from fastapi import APIRouter, Depends, FastAPI
from ns_testsupport import TEST_SECRET, make_settings
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

HASH = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$aGFzaGhhc2hoYXNoaGFzaA"

__all__ = ["PUBLIC", "TEST_SECRET"]


def make_user(
    factory: sessionmaker[Session],
    username: str,
    role: str = "viewer",
    *,
    active: bool = True,
    must_change: bool = False,
) -> uuid.UUID:
    with factory() as s:
        role_id = s.execute(select(Role.id).where(Role.name == role)).scalar_one()
        user = UserRepository(s).create(
            username=username, password_hash=HASH, role_id=role_id, email=f"{username}@example.test"
        )
        user.is_active = active
        user.must_change_password = must_change
        s.commit()
        return user.id


def token_for(user_id: uuid.UUID, *, now: datetime | None = None, minutes: int = 15) -> str:
    return create_access_token(
        user_id, secret_key=TEST_SECRET, ttl=timedelta(minutes=minutes), now=now or datetime.now(UTC)
    ).token


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def perm_slug(permission: Permission) -> str:
    return permission.value.replace(":", "-")


def probe_routers() -> list[APIRouter]:
    """Routers shaped like the real ones (secure by default), with probe routes for every permission."""
    protected = APIRouter(prefix="/api/v1/probe", dependencies=[Depends(get_current_user)])

    @protected.get("/whoami")
    def whoami(user: Annotated[CurrentUser, Depends(get_current_user)]) -> dict[str, Any]:
        return {
            "id": str(user.id),
            "username": user.username,
            "role": user.role,
            "permissions": sorted(p.value for p in user.permissions),
        }

    for permission in Permission:
        action = AuditAction.ALERTS_EXPORT if permission is Permission.DATA_EXPORT else None

        def make(p: Permission = permission) -> Any:
            def handler() -> dict[str, str]:
                return {"allowed": p.value}

            return handler

        protected.add_api_route(
            f"/perm/{perm_slug(permission)}",
            make(),
            methods=["GET"],
            dependencies=[Depends(require_permission(permission, audit_action=action))],
        )

    @protected.get("/items/{item_id}", dependencies=[Depends(require_permission(Permission.SYSTEM_ADMIN))])
    def item(item_id: int) -> dict[str, int]:
        return {"item": item_id}

    @protected.post("/write", dependencies=[Depends(require_permission(Permission.ALERTS_WRITE))])
    def write() -> dict[str, bool]:
        return {"ok": True}

    self_service = APIRouter(
        prefix="/api/v1/probe-self", dependencies=[Depends(get_current_user_allow_password_change)]
    )

    @self_service.get("/me")
    def me(user: Annotated[CurrentUser, Depends(get_current_user_allow_password_change)]) -> dict[str, str]:
        return {"username": user.username}

    return [protected, self_service]


def build_probe_app(environment: str = "test", **settings: object) -> FastAPI:
    app = create_app(make_settings(environment=environment, **settings))
    for router in probe_routers():
        app.include_router(router)
    return app
