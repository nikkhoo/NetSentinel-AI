"""Authentication dependencies through real HTTP requests on PostgreSQL (BC-T6; D-024)."""

from __future__ import annotations

import logging
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import jwt
import pytest
from app.api.auth_deps import PUBLIC, get_current_user_service, require_permission
from app.models.auth import Role, User
from app.security.permissions import Permission, permissions_for_role
from app.services.audit import AuditAction
from app.services.current_user import CurrentUserService
from fastapi import FastAPI
from fastapi.testclient import TestClient
from ns_authsupport import HASH, bearer, build_probe_app, make_user, perm_slug, token_for  # noqa: F401
from ns_testsupport import TEST_SECRET
from sqlalchemy import Engine, select, text, update
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker

pytestmark = pytest.mark.db

WHOAMI = "/api/v1/probe/whoami"
EXPORT = "/api/v1/probe/perm/" + perm_slug(Permission.DATA_EXPORT)
MANAGE = "/api/v1/probe/perm/" + perm_slug(Permission.USERS_MANAGE)


@pytest.fixture
def factory(migrated_engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=migrated_engine, expire_on_commit=False)


@pytest.fixture
def app(migrated_engine: Engine) -> FastAPI:
    return build_probe_app()


@pytest.fixture
def client(app: FastAPI) -> TestClient:
    return TestClient(app, raise_server_exceptions=False)


def _comparable(response) -> tuple[int, dict[str, object], str | None]:  # type: ignore[no-untyped-def]
    body = response.json()
    body.pop("request_id", None)
    return response.status_code, body, response.headers.get("www-authenticate")


# ---- valid tokens ----------------------------------------------------------------------------------


@pytest.mark.parametrize("role", ["viewer", "analyst", "admin"])
def test_valid_token_for_every_role_maps_to_the_database_user(
    client: TestClient, factory: sessionmaker[Session], role: str
) -> None:
    uid = make_user(factory, f"w_{role}", role)
    response = client.get(WHOAMI, headers=bearer(token_for(uid)))
    assert response.status_code == 200
    assert response.json() == {
        "id": str(uid),
        "username": f"w_{role}",
        "role": role,
        "permissions": sorted(p.value for p in permissions_for_role(role)),
    }


def test_lower_case_scheme_is_accepted(client: TestClient, factory: sessionmaker[Session]) -> None:
    uid = make_user(factory, "scheme")
    assert client.get(WHOAMI, headers={"Authorization": f"bearer {token_for(uid)}"}).status_code == 200


# ---- identical generic 401 for every failure -------------------------------------------------------


def _cases(uid: uuid.UUID) -> dict[str, dict[str, str]]:
    good = token_for(uid)
    now = datetime.now(UTC)
    header, payload, signature = good.split(".")
    flipped = ("A" if signature[0] != "A" else "B") + signature[1:]
    other_key = jwt.encode(jwt.decode(good, options={"verify_signature": False}), "x" * 40, algorithm="HS256")
    none_alg = jwt.encode(jwt.decode(good, options={"verify_signature": False}), None, algorithm="none")
    return {
        "missing": {},
        "empty_bearer": {"Authorization": "Bearer "},
        "bare_scheme": {"Authorization": "Bearer"},
        "wrong_scheme_basic": {"Authorization": f"Basic {good}"},
        "wrong_scheme_token": {"Authorization": f"Token {good}"},
        "no_scheme": {"Authorization": good},
        "garbage": {"Authorization": "Bearer not.a.jwt"},
        "tampered_signature": {"Authorization": f"Bearer {header}.{payload}.{flipped}"},
        "tampered_payload": {"Authorization": f"Bearer {header}.{payload[:-2]}AA.{signature}"},
        "wrong_key": {"Authorization": f"Bearer {other_key}"},
        "alg_none": {"Authorization": f"Bearer {none_alg}"},
        "expired": {"Authorization": f"Bearer {token_for(uid, now=now - timedelta(hours=2))}"},
        "future_iat": {"Authorization": f"Bearer {token_for(uid, now=now + timedelta(hours=1))}"},
        "unknown_sub": {"Authorization": f"Bearer {token_for(uuid.uuid4())}"},
        "oversized": {"Authorization": "Bearer " + "a" * 3000},
        "non_ascii": {"Authorization": "Bearer tøken-ünïcode".encode("latin-1")},  # type: ignore[dict-item]
    }


def test_every_authentication_failure_gets_the_identical_generic_401(
    client: TestClient, factory: sessionmaker[Session]
) -> None:
    uid = make_user(factory, "victim")
    inactive = make_user(factory, "inactive", active=False)
    cases = _cases(uid)
    cases["inactive_user"] = bearer(token_for(inactive))
    seen = {name: _comparable(client.get(WHOAMI, headers=headers)) for name, headers in cases.items()}
    statuses = {s for s, _, _ in seen.values()}
    assert statuses == {401}, {n: v[0] for n, v in seen.items() if v[0] != 401}
    assert len({repr(v) for v in seen.values()}) == 1  # identical body, title, detail and header
    _status, body, header = next(iter(seen.values()))
    assert header == "Bearer" and body["detail"] == "Not authenticated" and body["title"] == "Unauthorized"
    assert "token" not in str(body).lower() and "expired" not in str(body).lower()


def test_credentials_are_read_only_from_the_authorization_header(
    client: TestClient, factory: sessionmaker[Session]
) -> None:
    token = token_for(make_user(factory, "viaquery"))
    assert client.get(WHOAMI, params={"access_token": token, "token": token}).status_code == 401
    client.cookies.set("access_token", token)
    client.cookies.set("ns_refresh", token)
    assert client.get(WHOAMI).status_code == 401


def test_a_jwt_role_claim_is_ignored(client: TestClient, factory: sessionmaker[Session]) -> None:
    uid = make_user(factory, "claimant", "viewer")
    now = int(datetime.now(UTC).timestamp())
    forged = jwt.encode(
        {
            "sub": str(uid), "iat": now, "exp": now + 600, "jti": uuid.uuid4().hex,
            "iss": "netsentinel", "aud": "netsentinel-api",
            "role": "admin", "roles": ["admin"], "is_admin": True,
            "permissions": [p.value for p in Permission],
        },
        TEST_SECRET,
        algorithm="HS256",
    )  # fmt: skip
    me = client.get(WHOAMI, headers=bearer(forged)).json()
    assert me["role"] == "viewer" and "users:manage" not in me["permissions"]
    assert client.get(MANAGE, headers=bearer(forged)).status_code == 403
    assert client.get(MANAGE, headers={**bearer(forged), "X-Role": "admin"}).status_code == 403


# ---- the database decides, on every request --------------------------------------------------------


def test_demotion_takes_effect_on_the_next_request_with_the_same_token(
    client: TestClient, factory: sessionmaker[Session]
) -> None:
    uid = make_user(factory, "demoted", "admin")
    headers = bearer(token_for(uid))
    assert client.get(MANAGE, headers=headers).status_code == 200
    with factory() as s:
        viewer = s.execute(select(Role.id).where(Role.name == "viewer")).scalar_one()
        s.execute(update(User).where(User.id == uid).values(role_id=viewer))
        s.commit()
    assert client.get(MANAGE, headers=headers).status_code == 403
    assert client.get(WHOAMI, headers=headers).json()["role"] == "viewer"


def test_deactivation_takes_effect_on_the_next_request_with_the_same_token(
    client: TestClient, factory: sessionmaker[Session]
) -> None:
    uid = make_user(factory, "deactivated", "admin")
    headers = bearer(token_for(uid))
    assert client.get(WHOAMI, headers=headers).status_code == 200
    with factory() as s:
        s.execute(update(User).where(User.id == uid).values(is_active=False))
        s.commit()
    response = client.get(WHOAMI, headers=headers)
    assert response.status_code == 401 and response.headers["www-authenticate"] == "Bearer"


def test_locked_until_is_not_checked_on_token_use(client: TestClient, factory: sessionmaker[Session]) -> None:
    uid = make_user(factory, "locked")
    with factory() as s:
        s.execute(
            update(User).where(User.id == uid).values(locked_until=datetime.now(UTC) + timedelta(hours=1))
        )
        s.commit()
    assert client.get(WHOAMI, headers=bearer(token_for(uid))).status_code == 200


# ---- authorisation ---------------------------------------------------------------------------------


def test_missing_permission_is_a_generic_403(client: TestClient, factory: sessionmaker[Session]) -> None:
    uid = make_user(factory, "viewer1")
    response = client.get(EXPORT, headers=bearer(token_for(uid)))
    assert response.status_code == 403
    body = response.json()
    assert body["detail"] == "Insufficient permissions" and body["title"] == "Forbidden"
    assert "data:export" not in response.text and "viewer" not in response.text
    assert "www-authenticate" not in response.headers


def test_the_authorisation_dependency_still_authenticates(client: TestClient) -> None:
    assert client.get(EXPORT).status_code == 401


# ---- must_change_password --------------------------------------------------------------------------


def test_must_change_password_restricts_normal_routes_but_not_self_service(
    client: TestClient, factory: sessionmaker[Session]
) -> None:
    uid = make_user(factory, "mustchange", "admin", must_change=True)
    headers = bearer(token_for(uid))
    for url in (WHOAMI, EXPORT, MANAGE, "/api/v1/probe/items/3"):
        response = client.get(url, headers=headers)
        assert response.status_code == 403 and response.json()["detail"] == "password_change_required", url
    assert client.post("/api/v1/probe/write", headers=headers).status_code == 403
    assert client.get("/api/v1/probe-self/me", headers=headers).json() == {"username": "mustchange"}


def test_the_lenient_dependency_still_requires_authentication(
    client: TestClient, factory: sessionmaker[Session]
) -> None:
    assert client.get("/api/v1/probe-self/me").status_code == 401
    inactive = make_user(factory, "inactive_self", active=False, must_change=True)
    assert client.get("/api/v1/probe-self/me", headers=bearer(token_for(inactive))).status_code == 401
    assert client.get("/api/v1/probe-self/me", headers={"Authorization": "Bearer junk"}).status_code == 401


# ---- fail closed -----------------------------------------------------------------------------------


def test_database_failure_during_authentication_is_a_503_without_details(
    app: FastAPI, factory: sessionmaker[Session], caplog: pytest.LogCaptureFixture
) -> None:
    uid = make_user(factory, "dbdown", "admin")

    def broken() -> Session:
        raise OperationalError(
            "SELECT secret_sql", {"p": "secret-param"}, Exception("password authentication failed")
        )

    app.dependency_overrides[get_current_user_service] = lambda: CurrentUserService(broken)
    with caplog.at_level(logging.DEBUG):
        response = TestClient(app, raise_server_exceptions=False).get(WHOAMI, headers=bearer(token_for(uid)))
    assert response.status_code == 503
    assert response.json()["detail"] == "Service unavailable"
    for leak in ("secret_sql", "secret-param", "password authentication", "OperationalError"):
        assert leak not in response.text
    assert "secret_sql" not in caplog.text and "secret-param" not in caplog.text


def test_missing_app_settings_fail_closed_with_503(factory: sessionmaker[Session]) -> None:
    from ns_authsupport import probe_routers

    bare = FastAPI()
    for router in probe_routers():
        bare.include_router(router)
    uid = make_user(factory, "nostate")
    assert (
        TestClient(bare, raise_server_exceptions=False)
        .get(WHOAMI, headers=bearer(token_for(uid)))
        .status_code
        == 503
    )


def test_a_too_short_secret_never_authenticates(factory: sessionmaker[Session]) -> None:
    app = build_probe_app()
    app.state.settings = SimpleNamespace(
        secret_key="short"
    )  # Settings itself forbids this; decode refuses too
    uid = make_user(factory, "weakkey")
    assert TestClient(app, raise_server_exceptions=False).get(
        WHOAMI, headers=bearer(token_for(uid))
    ).status_code in {401, 503}


# ---- no secrets in logs ----------------------------------------------------------------------------


def test_tokens_and_headers_never_reach_the_logs(
    client: TestClient, factory: sessionmaker[Session], caplog: pytest.LogCaptureFixture
) -> None:
    uid = make_user(factory, "logcheck")
    good = token_for(uid)
    expired = token_for(uid, now=datetime.now(UTC) - timedelta(hours=2))
    with caplog.at_level(logging.DEBUG):
        client.get(WHOAMI, headers=bearer(good))
        client.get(WHOAMI, headers=bearer(expired))
        client.get(WHOAMI, headers={"Authorization": "Bearer sup3r-s3cret-garbage"})
        client.get(EXPORT, headers=bearer(good))
    text_ = caplog.text
    for secret in (
        good,
        expired,
        good.split(".")[1],
        good.split(".")[2],
        "sup3r-s3cret-garbage",
        TEST_SECRET,
    ):
        assert secret not in text_


# ---- HEAD, OPTIONS, public routes, factory checks --------------------------------------------------


def test_head_on_a_get_route_cannot_bypass_authentication(client: TestClient) -> None:
    # Older Starlette/FastAPI register GET only, so HEAD is 405. Newer releases serve HEAD for GET routes
    # through the route's dependencies, so an unauthenticated HEAD is 401. Either way it must never succeed
    # and never carry protected data; only that invariant is asserted (the status is version-dependent).
    for headers in ({}, {"Authorization": "Bearer not-a-valid-token"}):
        response = client.head(WHOAMI, headers=headers)
        assert response.status_code in (401, 405)
        assert response.content == b""
        if response.status_code == 401:  # served through the authentication dependency, like GET
            assert response.headers.get("www-authenticate") == client.get(
                WHOAMI, headers=headers
            ).headers.get("www-authenticate")


def test_options_without_cors_headers_is_not_served(client: TestClient) -> None:
    assert client.options(WHOAMI).status_code == 405


def test_cors_preflight_is_answered_by_middleware_and_exposes_no_data(migrated_engine: Engine) -> None:
    app = build_probe_app(cors_origins=["https://ui.example.test"])
    client = TestClient(app, raise_server_exceptions=False)
    preflight = client.options(
        WHOAMI,
        headers={
            "Origin": "https://ui.example.test",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "Authorization",
        },
    )
    assert preflight.status_code == 200 and preflight.text == "OK"  # no handler ran, no data
    assert client.get(WHOAMI, headers={"Origin": "https://ui.example.test"}).status_code == 401


def test_health_and_ready_stay_public_even_with_a_bad_token(client: TestClient) -> None:
    assert client.get("/api/v1/system/health").json()["status"] == "ok"
    assert client.get("/api/v1/system/health", headers={"Authorization": "Bearer junk"}).status_code == 200
    assert client.get("/api/v1/system/ready").status_code == 200  # migrated test database


def test_public_marker_constant_is_not_mutated_by_app_creation(app: FastAPI) -> None:
    assert PUBLIC == {"x-ns-public": True}


def test_require_permission_validates_its_arguments_when_the_route_is_declared() -> None:
    with pytest.raises(TypeError):
        require_permission(Permission.DATA_EXPORT, audit_action="alerts.export")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        require_permission("not:a:permission")  # type: ignore[arg-type]
    assert callable(require_permission(Permission.DATA_EXPORT, audit_action=AuditAction.ALERTS_EXPORT))
    assert callable(require_permission("alerts:read"))  # type: ignore[arg-type]  # a valid string coerces


def test_unrelated_sql_still_works_after_auth_requests(
    client: TestClient, factory: sessionmaker[Session]
) -> None:
    uid = make_user(factory, "after")
    client.get(WHOAMI, headers=bearer(token_for(uid)))
    with factory() as s:
        assert s.execute(text("SELECT 1")).scalar_one() == 1
