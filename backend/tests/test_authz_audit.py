"""Denied permission checks are audited through the independent BC-T5 service (BC-T6, D-027, F12)."""

from __future__ import annotations

import json
import logging
import threading
from collections.abc import Iterator

import pytest
from app.api.auth_deps import get_audit_service, get_current_user_service, require_permission
from app.core.database import get_db
from app.models.system import AuditLog
from app.security.permissions import Permission
from app.services.audit import AuditAction, AuditService
from app.services.current_user import CurrentUserService
from fastapi import APIRouter, Depends, FastAPI
from fastapi.testclient import TestClient
from ns_authsupport import bearer, build_probe_app, make_user, perm_slug, probe_routers, token_for
from sqlalchemy import Engine, create_engine, select, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker

pytestmark = pytest.mark.db

SECRET = "s3cr3t-query-value"
EXPORT = "/api/v1/probe/perm/" + perm_slug(Permission.DATA_EXPORT)
MANAGE = "/api/v1/probe/perm/" + perm_slug(Permission.USERS_MANAGE)


@pytest.fixture
def factory(migrated_engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=migrated_engine, expire_on_commit=False)


@pytest.fixture
def app(migrated_engine: Engine) -> FastAPI:
    return build_probe_app()


def _rows(factory: sessionmaker[Session]) -> list[AuditLog]:
    with factory() as fresh:  # a brand-new Session: only committed rows are visible
        return list(fresh.execute(select(AuditLog).order_by(AuditLog.id)).scalars())


def test_denied_export_writes_an_audited_row_visible_to_a_fresh_session(
    app: FastAPI, factory: sessionmaker[Session]
) -> None:
    uid = make_user(factory, "viewer_x")
    client = TestClient(app, raise_server_exceptions=False, client=("203.0.113.5", 50000))
    response = client.get(
        EXPORT,
        headers={**bearer(token_for(uid)), "User-Agent": "pytest-agent/1.0"},
        params={"token": SECRET, "q": "x"},
    )
    assert response.status_code == 403
    (row,) = _rows(factory)
    assert (row.actor_id, row.action, row.outcome) == (uid, "alerts.export", "denied")
    assert str(row.client_ip) == "203.0.113.5" and row.user_agent == "pytest-agent/1.0"
    assert row.details == {
        "required_permission": "data:export",
        "role": "viewer",
        "method": "GET",
        "route": EXPORT,
    }


def test_default_action_is_authz_denied_and_the_route_is_a_template_not_the_raw_url(
    app: FastAPI, factory: sessionmaker[Session]
) -> None:
    uid = make_user(factory, "viewer_y")
    headers = bearer(token_for(uid))
    client = TestClient(app, raise_server_exceptions=False)
    assert client.get("/api/v1/probe/items/424242", headers=headers).status_code == 403
    assert client.get(MANAGE, headers=headers).status_code == 403
    items, manage = _rows(factory)
    assert items.action == manage.action == "authz.denied" == AuditAction.AUTHZ_DENIED
    assert items.details is not None and items.details["route"] == "/api/v1/probe/items/{item_id}"
    assert "424242" not in json.dumps(items.details)
    assert manage.details is not None and manage.details["required_permission"] == "users:manage"


def test_audit_row_contains_no_secrets_query_strings_or_credentials(
    app: FastAPI, factory: sessionmaker[Session]
) -> None:
    uid = make_user(factory, "viewer_z")
    token = token_for(uid)
    TestClient(app, raise_server_exceptions=False).get(
        EXPORT + f"?access_token={SECRET}&password={SECRET}",
        headers={
            **bearer(token),
            "Cookie": f"ns_refresh={SECRET}",
            "X-Api-Key": SECRET,
            "User-Agent": "ua " + "u" * 3000,
        },
    )
    (row,) = _rows(factory)
    stored = json.dumps(
        {c.name: str(getattr(row, c.name)) for c in AuditLog.__table__.columns}  # type: ignore[attr-defined]
    )
    for secret in (SECRET, token, token.split(".")[2], "access_token", "Cookie", "ns_refresh"):
        assert secret not in stored
    assert row.user_agent is not None and len(row.user_agent) == 1024  # capped by the BC-T5 service
    assert set(row.details or {}) == {"required_permission", "role", "method", "route"}


def test_a_failed_audit_write_still_returns_403_without_leaking(
    app: FastAPI, factory: sessionmaker[Session], caplog: pytest.LogCaptureFixture
) -> None:
    uid = make_user(factory, "viewer_f")

    def broken() -> Session:
        raise OperationalError("INSERT secret_sql", {"p": SECRET}, Exception(f"refused {SECRET}"))

    app.dependency_overrides[get_audit_service] = lambda: AuditService(broken)
    with caplog.at_level(logging.DEBUG):
        response = TestClient(app, raise_server_exceptions=False).get(EXPORT, headers=bearer(token_for(uid)))
    assert response.status_code == 403 and response.json()["detail"] == "Insufficient permissions"
    assert _rows(factory) == []
    assert SECRET not in caplog.text and SECRET not in response.text and "secret_sql" not in caplog.text
    assert any(
        r.levelno == logging.ERROR and r.name == "netsentinel.audit" for r in caplog.records
    )  # BC-T5 security event


def test_an_audit_service_that_raises_still_gives_403(app: FastAPI, factory: sessionmaker[Session]) -> None:
    class Exploding:
        def record(self, **_: object) -> bool:
            raise RuntimeError(f"boom {SECRET}")

    uid = make_user(factory, "viewer_e")
    app.dependency_overrides[get_audit_service] = lambda: Exploding()
    response = TestClient(app, raise_server_exceptions=False).get(EXPORT, headers=bearer(token_for(uid)))
    assert response.status_code == 403 and SECRET not in response.text


def test_401_and_password_change_403_write_no_audit_rows(
    app: FastAPI, factory: sessionmaker[Session]
) -> None:
    client = TestClient(app, raise_server_exceptions=False)
    must = make_user(factory, "must_audit", "admin", must_change=True)
    inactive = make_user(factory, "inactive_audit", "admin", active=False)
    assert client.get(EXPORT).status_code == 401
    assert client.get(EXPORT, headers={"Authorization": "Bearer junk"}).status_code == 401
    assert client.get(EXPORT, headers=bearer(token_for(inactive))).status_code == 401
    assert client.get(EXPORT, headers=bearer(token_for(must))).status_code == 403
    assert _rows(factory) == []


def test_allowed_requests_write_no_audit_rows(app: FastAPI, factory: sessionmaker[Session]) -> None:
    uid = make_user(factory, "analyst_ok", "analyst")
    assert TestClient(app).get(EXPORT, headers=bearer(token_for(uid))).status_code == 200
    assert _rows(factory) == []


def test_http_level_role_by_permission_matrix_and_one_audit_row_per_denial(
    app: FastAPI, factory: sessionmaker[Session]
) -> None:
    from app.security.permissions import permissions_for_role

    client = TestClient(app, raise_server_exceptions=False)
    denials = 0
    for role in ("viewer", "analyst", "admin"):
        headers = bearer(token_for(make_user(factory, f"m_{role}", role)))
        for permission in Permission:
            response = client.get(f"/api/v1/probe/perm/{perm_slug(permission)}", headers=headers)
            allowed = permission in permissions_for_role(role)
            assert response.status_code == (200 if allowed else 403), (role, permission)
            denials += 0 if allowed else 1
    rows = _rows(factory)
    assert len(rows) == denials == 4 + 2  # viewer lacks 4, analyst lacks 2, admin none
    assert {r.outcome for r in rows} == {"denied"}
    assert {r.action for r in rows} == {"alerts.export", "authz.denied"}


def test_audit_uses_a_different_connection_from_the_request_session(
    migrated_engine: Engine, factory: sessionmaker[Session]
) -> None:
    request_pids: list[int] = []
    audit_pids: list[int] = []

    def touch_db(db: Session = Depends(get_db)) -> None:  # noqa: B008
        request_pids.append(db.execute(text("SELECT pg_backend_pid()")).scalar_one())  # opens a transaction

    class PidSession(Session):
        def commit(self) -> None:
            audit_pids.append(self.execute(text("SELECT pg_backend_pid()")).scalar_one())
            super().commit()

    app = build_probe_app()
    router = APIRouter()

    @router.get(
        "/api/v1/probe/touch",
        dependencies=[
            Depends(touch_db),  # the request Session now holds a connection and an open transaction
            Depends(require_permission(Permission.SYSTEM_ADMIN)),
        ],
    )
    def touch() -> dict[str, bool]:
        return {"ok": True}

    from app.api.auth_deps import get_current_user

    guarded = APIRouter(dependencies=[Depends(get_current_user)])
    guarded.include_router(router)
    app.include_router(guarded)
    app.dependency_overrides[get_audit_service] = lambda: AuditService(
        sessionmaker(bind=migrated_engine, class_=PidSession, expire_on_commit=False)
    )
    uid = make_user(factory, "viewer_pid")
    response = TestClient(app, raise_server_exceptions=False).get(
        "/api/v1/probe/touch", headers=bearer(token_for(uid))
    )
    assert response.status_code == 403
    assert len(request_pids) == 1 and len(audit_pids) == 1 and request_pids[0] != audit_pids[0]
    assert len(_rows(factory)) == 1


@pytest.fixture
def tiny_pool_engine(pg_database: str) -> Iterator[Engine]:
    engine = create_engine(pg_database, pool_size=1, max_overflow=0, pool_timeout=5)
    try:
        yield engine
    finally:
        engine.dispose()


def test_a_one_connection_pool_does_not_deadlock_on_denied_requests(
    migrated_engine: Engine, tiny_pool_engine: Engine, factory: sessionmaker[Session]
) -> None:
    tiny = sessionmaker(bind=tiny_pool_engine, expire_on_commit=False)
    app = build_probe_app()
    app.dependency_overrides[get_db] = lambda: tiny()
    app.dependency_overrides[get_current_user_service] = lambda: CurrentUserService(tiny)
    app.dependency_overrides[get_audit_service] = lambda: AuditService(tiny)
    viewer = make_user(factory, "pool_viewer")
    admin = make_user(factory, "pool_admin", "admin")
    results: list[int] = []

    def denied() -> None:
        r = TestClient(app, raise_server_exceptions=False).get(
            "/api/v1/probe/items/7", headers=bearer(token_for(viewer))
        )
        results.append(r.status_code)

    threads = [threading.Thread(target=denied) for _ in range(6)]
    [t.start() for t in threads]
    [t.join(timeout=60) for t in threads]
    assert sorted(results) == [403] * 6  # every request finished: no deadlock, no pool timeout
    assert len(_rows(factory)) == 6  # and every denial was audited
    assert TestClient(app).get("/api/v1/probe/items/7", headers=bearer(token_for(admin))).json() == {
        "item": 7
    }
    assert tiny_pool_engine.pool.checkedout() == 0  # type: ignore[attr-defined]


def test_probe_routers_are_the_only_extra_routes_in_these_tests() -> None:
    assert len(probe_routers()) == 2
