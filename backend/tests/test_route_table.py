"""Route-table security tests (BC-T6, D-027): a route without authentication must fail the build."""

from __future__ import annotations

from pathlib import Path

import pytest
from app.api.auth_deps import PUBLIC, get_current_user
from app.api.v1.router import protected_router, public_router, self_service_router
from app.main import create_app
from fastapi import APIRouter, Depends, FastAPI
from fastapi.testclient import TestClient
from ns_authsupport import bearer, build_probe_app, make_user, token_for
from ns_routecheck import (
    PUBLIC_ALLOW_LIST,
    REQUIRED_PUBLIC,
    SELF_SERVICE_ALLOWED,
    find_hidden_route_constructs,
    find_route_violations,
    operations,
    scan_tree,
)
from ns_testsupport import make_settings
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

APP_ROOT = Path(__file__).resolve().parents[1] / "app"
ENVIRONMENTS = [("development", True), ("test", True), ("production", False)]


# ---- the real application ------------------------------------------------------------------------


@pytest.mark.parametrize(("environment", "docs"), ENVIRONMENTS)
def test_the_real_app_has_exactly_the_public_routes_and_no_violations(environment: str, docs: bool) -> None:
    app = create_app(make_settings(environment=environment))
    assert find_route_violations(app, docs_enabled=docs) == []
    ops = {(m, p) for m, p, op in operations(app)}
    assert ops >= REQUIRED_PUBLIC
    assert ops == REQUIRED_PUBLIC  # BC-T6 adds no other route: no fake endpoints, no placeholder auth routes


@pytest.mark.parametrize(("environment", "docs"), ENVIRONMENTS)
def test_an_app_with_protected_probe_routes_has_no_violations(environment: str, docs: bool) -> None:
    app = build_probe_app(environment)
    assert find_route_violations(app, docs_enabled=docs) == []
    protected = [(m, p) for m, p, op in operations(app) if "security" in op]
    assert len(protected) >= 8 and all(p.startswith("/api/v1/probe") for _, p in protected)


def test_public_allow_list_is_the_approved_four_and_reserves_the_auth_routes() -> None:
    assert {
        ("get", "/api/v1/system/health"),
        ("get", "/api/v1/system/ready"),
        ("post", "/api/v1/auth/login"),
        ("post", "/api/v1/auth/refresh"),
    } == PUBLIC_ALLOW_LIST


def test_docs_routes_are_accounted_for_per_environment() -> None:
    dev = create_app(make_settings(environment="development"))
    prod = create_app(make_settings(environment="production"))
    dev_paths = {r.path for r in dev.routes if isinstance(getattr(r, "path", None), str)}
    prod_paths = {r.path for r in prod.routes if isinstance(getattr(r, "path", None), str)}
    assert dev_paths == {"/api/v1/openapi.json", "/api/v1/docs", "/docs/oauth2-redirect"}
    assert prod_paths == set()
    assert TestClient(prod).get("/api/v1/docs").status_code == 404
    assert TestClient(prod).get("/api/v1/openapi.json").status_code == 404
    assert TestClient(dev).get("/api/v1/openapi.json").status_code == 200  # intentionally public in dev only


def test_the_router_structure_is_secure_by_default() -> None:
    def deps(router: APIRouter) -> list[object]:
        return [d.dependency for d in router.dependencies]

    assert deps(public_router) == []
    assert deps(protected_router) == [get_current_user]
    assert len(deps(self_service_router)) == 1 and deps(self_service_router)[0] is not get_current_user


# ---- negative demonstrations: the checker must catch each mistake --------------------------------


def _fresh() -> FastAPI:
    return build_probe_app("test")


def test_checker_catches_an_unprotected_top_level_endpoint() -> None:
    app = _fresh()

    @app.get("/api/v1/scratch/open")
    def open_route() -> dict[str, bool]:
        return {"ok": True}

    problems = find_route_violations(app, docs_enabled=True)
    assert any("GET /api/v1/scratch/open: neither protected nor marked public" in p for p in problems)
    assert any("unauthenticated request got 200" in p for p in problems)


def test_checker_catches_an_unprotected_nested_router() -> None:
    app = _fresh()
    inner, outer = APIRouter(prefix="/inner"), APIRouter(prefix="/outer")

    @inner.get("/leaf")
    def leaf() -> dict[str, bool]:
        return {"ok": True}

    outer.include_router(inner)
    app.include_router(outer, prefix="/api/v1/scratch")
    problems = find_route_violations(app, docs_enabled=True)
    assert any("/api/v1/scratch/outer/inner/leaf: neither protected nor marked public" in p for p in problems)


def test_checker_accepts_a_nested_router_that_inherits_authentication() -> None:
    app = _fresh()
    inner = APIRouter(prefix="/inner")

    @inner.get("/leaf")
    def leaf() -> dict[str, bool]:
        return {"ok": True}

    outer = APIRouter(prefix="/api/v1/scratch", dependencies=[Depends(get_current_user)])
    outer.include_router(inner)
    app.include_router(outer)
    assert find_route_violations(app, docs_enabled=True) == []


def test_checker_catches_a_public_marker_outside_the_allow_list() -> None:
    app = _fresh()

    @app.get("/api/v1/scratch/pub", openapi_extra=PUBLIC)
    def pub() -> dict[str, bool]:
        return {"ok": True}

    problems = find_route_violations(app, docs_enabled=True)
    assert any("GET /api/v1/scratch/pub: public marker outside the allow-list" in p for p in problems)


def test_checker_catches_a_route_with_only_an_unrelated_dependency() -> None:
    app = _fresh()

    def unrelated() -> None:
        return None

    @app.get("/api/v1/scratch/dep", dependencies=[Depends(unrelated)])
    def dep() -> dict[str, bool]:
        return {"ok": True}

    problems = find_route_violations(app, docs_enabled=True)
    assert any("GET /api/v1/scratch/dep: neither protected nor marked public" in p for p in problems)


def test_checker_catches_a_missing_required_public_route() -> None:
    app = FastAPI()
    problems = find_route_violations(app, docs_enabled=True)
    assert any("required public route is missing" in p for p in problems)


def test_checker_catches_an_unexpected_plain_route() -> None:
    from starlette.responses import PlainTextResponse

    app = _fresh()
    app.add_route("/leaked", lambda request: PlainTextResponse("x"))
    assert any(
        "/leaked: unexpected route outside OpenAPI" in p
        for p in find_route_violations(app, docs_enabled=True)
    )


def test_a_hidden_top_level_route_is_caught_by_the_non_openapi_layer() -> None:
    app = _fresh()

    @app.get("/api/v1/scratch/hidden", include_in_schema=False)
    def hidden() -> dict[str, bool]:
        return {"secret": True}

    assert (
        TestClient(app).get("/api/v1/scratch/hidden").status_code == 200
    )  # reachable without authentication
    problems = find_route_violations(app, docs_enabled=True)
    assert any("/api/v1/scratch/hidden: unexpected route outside OpenAPI" in p for p in problems)


def test_a_hidden_route_inside_an_included_router_is_invisible_so_the_ast_rule_must_catch_it() -> None:
    app = _fresh()
    router = APIRouter(prefix="/api/v1/scratch")

    @router.get("/hidden", include_in_schema=False)
    def hidden() -> dict[str, bool]:
        return {"secret": True}

    app.include_router(router)
    assert (
        TestClient(app).get("/api/v1/scratch/hidden").status_code == 200
    )  # reachable without authentication
    assert find_route_violations(app, docs_enabled=True) == []  # layers 1-3 cannot see it (opaque router)
    source = '@router.get("/hidden", include_in_schema=False)\ndef hidden(): ...\n'
    assert find_hidden_route_constructs(source, "scratch.py") == ["scratch.py:1: include_in_schema=False"]


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("app.mount('/static', files)", "mount(...)"),
        ("app.websocket('/ws')(handler)", "WebSocket route registration"),
        ("router.add_websocket_route('/ws', h)", "WebSocket route registration"),
        ("routes = [WebSocketRoute('/ws', h)]", "WebSocketRoute(...)"),
        ("routes = [Mount('/x', app=y)]", "Mount(...)"),
        ("APIRouter(include_in_schema=False)", "include_in_schema=False"),
    ],
)
def test_ast_hygiene_flags_each_forbidden_construct(source: str, expected: str) -> None:
    assert [expected in f for f in find_hidden_route_constructs(source)] == [True]


def test_ast_hygiene_allows_ordinary_code() -> None:
    assert (
        find_hidden_route_constructs(
            "@router.get('/x', include_in_schema=True)\ndef f(): ...\nx.mount_point = 1\n"
        )
        == []
    )


def test_the_backend_source_has_no_hidden_route_constructs() -> None:
    """Why: routes excluded from OpenAPI, WebSockets and mounted sub-apps can hide inside included routers,
    where the route-table checks (OpenAPI operations plus the app's own plain routes) cannot see them."""
    assert scan_tree(APP_ROOT) == []


# ---- behavioural pass with a must-change-password user (needs the database) ----------------------


@pytest.mark.db
def test_must_change_password_user_may_only_use_the_self_service_operations(migrated_engine: Engine) -> None:
    factory = sessionmaker(bind=migrated_engine, expire_on_commit=False)
    uid = make_user(factory, "must_all", "admin", must_change=True)
    app = build_probe_app()
    client = TestClient(app, raise_server_exceptions=False)
    headers = bearer(token_for(uid))
    seen_self = set()
    for method, path, op in operations(app):
        if "security" not in op:
            continue
        url = path.replace("{item_id}", "1")
        response = client.request(method.upper(), url, headers=headers)
        blocked = response.status_code == 403 and response.json().get("detail") == "password_change_required"
        if (method, path) in SELF_SERVICE_ALLOWED:
            assert response.status_code == 200, (method, path)
            seen_self.add((method, path))
        else:
            assert blocked, (method, path, response.status_code)
    assert seen_self == {("get", "/api/v1/probe-self/me")}


def _unused(_: Session) -> None:  # keeps the Session import meaningful for type checkers
    return None
