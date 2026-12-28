import json
import logging

from app.main import create_app
from fastapi import FastAPI
from fastapi.testclient import TestClient
from ns_testsupport import make_settings
from pydantic import BaseModel


def test_health_is_ok_without_database(client: TestClient) -> None:
    r = client.get("/api/v1/system/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_security_headers_and_request_id(client: TestClient) -> None:
    r = client.get("/api/v1/system/health")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["cache-control"] == "no-store"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert len(r.headers["x-request-id"]) >= 8


def test_valid_incoming_request_id_is_kept_and_invalid_replaced(client: TestClient) -> None:
    ok = client.get("/api/v1/system/health", headers={"X-Request-ID": "abc-12345678"})
    assert ok.headers["x-request-id"] == "abc-12345678"
    bad = client.get("/api/v1/system/health", headers={"X-Request-ID": "bad id\twith spaces!"})
    assert bad.headers["x-request-id"] != "bad id\twith spaces!"


def test_unknown_route_is_problem_json_with_request_id(client: TestClient) -> None:
    r = client.get("/api/v1/nope")
    assert r.status_code == 404
    assert r.headers["content-type"].startswith("application/problem+json")
    body = r.json()
    assert body["status"] == 404 and body["title"] == "Not found"
    assert body["request_id"] == r.headers["x-request-id"]


def _app_with_probe_routes() -> TestClient:
    app: FastAPI = create_app(make_settings())

    class Payload(BaseModel):
        count: int

    @app.post("/__probe/validate")
    def validate(p: Payload) -> dict[str, int]:
        return {"count": p.count}

    @app.get("/__probe/boom")
    def boom() -> None:
        raise RuntimeError("secret-internal-detail postgres://user:pw@host/db")

    return TestClient(app, raise_server_exceptions=False)


def test_validation_error_is_problem_json(point_app_at) -> None:  # type: ignore[no-untyped-def]
    point_app_at("postgresql+psycopg://nobody@127.0.0.1:1/none")
    r = _app_with_probe_routes().post("/__probe/validate", json={"count": "not-a-number"})
    assert r.status_code == 422
    assert r.headers["content-type"].startswith("application/problem+json")
    assert r.json()["errors"][0]["loc"][-1] == "count"


def test_unhandled_error_does_not_leak_details(point_app_at) -> None:  # type: ignore[no-untyped-def]
    point_app_at("postgresql+psycopg://nobody@127.0.0.1:1/none")
    r = _app_with_probe_routes().get("/__probe/boom")
    assert r.status_code == 500
    text = json.dumps(r.json())
    assert "secret-internal-detail" not in text and "postgres://" not in text
    assert r.json()["title"] == "Internal server error"


class _Collect(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


def test_unhandled_error_keeps_request_id_and_security_headers(point_app_at) -> None:  # type: ignore[no-untyped-def]
    """Regression: the 500 used to bypass the request middleware (no headers, request_id null, no log)."""
    point_app_at("postgresql+psycopg://nobody@127.0.0.1:1/none")
    client = _app_with_probe_routes()  # builds the app (and its logging setup) first
    collector = _Collect()
    request_logger = logging.getLogger("app.request")
    request_logger.addHandler(collector)
    try:
        r = client.get("/__probe/boom", headers={"X-Request-ID": "abcdefgh1234"})
    finally:
        request_logger.removeHandler(collector)
    # Exactly one request log entry for this request id, carrying the real status and path.
    entries = [x for x in collector.records if getattr(x, "request_id", None) == "abcdefgh1234"]
    assert len(entries) == 1
    assert (entries[0].status, entries[0].path, entries[0].method) == (500, "/__probe/boom", "GET")  # type: ignore[attr-defined]
    assert r.status_code == 500
    assert r.headers["x-request-id"] == "abcdefgh1234" and r.json()["request_id"] == "abcdefgh1234"
    assert r.headers["x-content-type-options"] == "nosniff" and r.headers["x-frame-options"] == "DENY"
    assert r.headers["content-type"].startswith("application/problem+json")


def test_request_id_must_match_in_full() -> None:
    from app.core.middleware import _SAFE_REQUEST_ID

    assert _SAFE_REQUEST_ID.fullmatch("abcdefgh1234")
    assert not _SAFE_REQUEST_ID.fullmatch("abcdefgh1234\n")  # `$` with match() would have accepted this
    assert not _SAFE_REQUEST_ID.fullmatch("short")


def test_docs_disabled_in_production(point_app_at) -> None:  # type: ignore[no-untyped-def]
    point_app_at("postgresql+psycopg://nobody@127.0.0.1:1/none")
    with TestClient(create_app(make_settings(environment="production"))) as c:
        assert c.get("/api/v1/docs").status_code == 404
        assert c.get("/api/v1/openapi.json").status_code == 404


def test_openapi_available_in_non_production(client: TestClient) -> None:
    r = client.get("/api/v1/openapi.json")
    assert r.status_code == 200
    assert "/api/v1/system/health" in r.json()["paths"]


def test_cors_allows_only_configured_origins(point_app_at) -> None:  # type: ignore[no-untyped-def]
    point_app_at("postgresql+psycopg://nobody@127.0.0.1:1/none")
    app = create_app(make_settings(cors_origins="http://ui.example"))
    with TestClient(app) as c:
        good = c.get("/api/v1/system/health", headers={"Origin": "http://ui.example"})
        bad = c.get("/api/v1/system/health", headers={"Origin": "http://evil.example"})
    assert good.headers.get("access-control-allow-origin") == "http://ui.example"
    assert "access-control-allow-origin" not in bad.headers


def test_ready_is_503_and_leaks_nothing_when_database_unreachable(client: TestClient) -> None:
    r = client.get("/api/v1/system/ready")
    assert r.status_code == 503
    assert r.json() == {
        "status": "not_ready",
        "checks": {"database": "unreachable", "migrations": "unknown"},
    }
    assert "127.0.0.1" not in r.text and "nobody" not in r.text
