"""BC-T2 API plumbing: pagination, strict query params, sorting, body-size guard, client IP, rate limiting.

No external services or real network traffic: everything runs against in-process probe routes.
(No `from __future__ import annotations` here: FastAPI resolves the probe-route annotations at import time.)
"""

import asyncio
import math
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest
from app.api.deps import ClientIpDep, PageDep, pagination_params, reject_unknown_query_params, sort_param
from app.core.body_limit import JSONBodyLimitMiddleware
from app.core.client_ip import parse_trusted_proxies, resolve_client_ip
from app.core.ratelimit import limiter
from app.main import create_app
from app.schemas.common import MAX_PAGE, Page, PageParams, SortParam
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.testclient import TestClient
from ns_testsupport import make_settings
from pydantic import BaseModel

PROXY_NET = "172.18.0.0/16"
PROXY = "172.18.0.5"
STRICT = [Depends(reject_unknown_query_params)]
SORT_FIELDS = ("detected_at", "severity", "status")
SORT_DEP = Depends(sort_param(SORT_FIELDS, "detected_at"))


class Item(BaseModel):
    name: str


class Body(BaseModel):
    text: str


# slowapi registers a decorated function once per decoration, so it is decorated once at import time, exactly
# like a real router module, and only *added* to each freshly built app.
@limiter.limit("2/minute")
def limited(request: Request) -> dict[str, bool]:
    return {"ok": True}


def build_app(**settings: object) -> FastAPI:
    app = create_app(make_settings(**settings))

    @app.get("/__probe/page", dependencies=STRICT)
    def page(params: PageDep) -> dict[str, int]:
        return {"page": params.page, "page_size": params.page_size, "offset": params.offset}

    @app.get("/__probe/sort", dependencies=STRICT)
    def sort(s: SortParam = SORT_DEP) -> dict[str, Any]:
        return {"field": s.field, "descending": s.descending}

    @app.get("/__probe/lax")
    def lax() -> dict[str, bool]:
        return {"ok": True}

    @app.get("/__probe/items", response_model=Page[Item])
    def items(params: PageDep) -> Page[Item]:
        return Page[Item].build([Item(name="a")], total=1, params=params)

    @app.get("/__probe/ip")
    def ip(addr: ClientIpDep) -> dict[str, str | None]:
        return {"ip": addr}

    @app.post("/__probe/json")
    def post_json(body: Body) -> dict[str, int]:
        return {"len": len(body.text)}

    @app.post("/__probe/raw")
    async def post_raw(request: Request) -> dict[str, int]:
        return {"len": len(await request.body())}

    app.add_api_route("/__probe/limited", limited, methods=["GET"])

    @app.get("/__probe/raise/{code}")
    def raise_code(code: int) -> None:
        raise HTTPException(status_code=code, detail="probe", headers={"X-Probe": "1"})

    @app.get("/__probe/boom")
    def boom() -> None:
        raise RuntimeError("secret internal detail")

    return app


def make_client(**settings: object) -> TestClient:
    trusted_peer = settings.pop("peer", ("203.0.113.9", 50000))
    return TestClient(build_app(**settings), client=trusted_peer, raise_server_exceptions=False)  # type: ignore[arg-type]


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    limiter.reset()
    with make_client() as c:
        yield c
    limiter.reset()


def assert_problem(r: Any, status: int, title: str) -> dict[str, Any]:
    assert r.status_code == status
    assert r.headers["content-type"].startswith("application/problem+json")
    body = r.json()
    assert body["status"] == status and body["title"] == title
    assert body["request_id"] == r.headers["x-request-id"]
    return body  # type: ignore[no-any-return]


# --- 1/2: pagination ---------------------------------------------------------------------------------------


def test_pagination_defaults(client: TestClient) -> None:
    assert client.get("/__probe/page").json() == {"page": 1, "page_size": 50, "offset": 0}


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("page=1&page_size=1", {"page": 1, "page_size": 1, "offset": 0}),
        ("page=3&page_size=200", {"page": 3, "page_size": 200, "offset": 400}),
        (f"page={MAX_PAGE}&page_size=10", {"page": MAX_PAGE, "page_size": 10, "offset": (MAX_PAGE - 1) * 10}),
    ],
)
def test_pagination_boundaries_accepted(client: TestClient, query: str, expected: dict[str, int]) -> None:
    assert client.get(f"/__probe/page?{query}").json() == expected


@pytest.mark.parametrize(
    "query",
    [
        "page=0",
        "page=-1",
        "page=abc",
        "page=1.5",
        "page=",
        f"page={MAX_PAGE + 1}",
        "page=99999999999999999999999",
        "page_size=0",
        "page_size=201",
        "page_size=-5",
        "page_size=x",
    ],
)
def test_invalid_page_values_are_422_problem_json(client: TestClient, query: str) -> None:
    body = assert_problem(client.get(f"/__probe/page?{query}"), 422, "Validation error")
    assert body["errors"] and body["errors"][0]["loc"][0] == "query"


def test_page_response_shape(client: TestClient) -> None:
    r = client.get("/__probe/items?page=2&page_size=10")
    assert r.json() == {"items": [{"name": "a"}], "total": 1, "page": 2, "page_size": 10}


def test_page_model_validation() -> None:
    assert PageParams().offset == 0
    assert pagination_params().page_size == 50


# --- 3: unknown query parameters ---------------------------------------------------------------------------


def test_unknown_query_params_rejected_with_names(client: TestClient) -> None:
    body = assert_problem(client.get("/__probe/page?page=1&pagesize=5&zzz=1"), 422, "Validation error")
    names = {e["loc"][1] for e in body["errors"]}
    assert names == {"pagesize", "zzz"}
    assert all(e["loc"][0] == "query" and e["type"] == "extra_forbidden" for e in body["errors"])


def test_known_params_pass_strict_check_and_lax_routes_are_unaffected(client: TestClient) -> None:
    assert client.get("/__probe/page?page=2").status_code == 200
    assert client.get("/__probe/sort?sort=-severity").status_code == 200  # declared by a sub-dependency
    assert client.get("/__probe/lax?anything=1").status_code == 200  # strictness is opt-in per route/router


# --- 4: sorting --------------------------------------------------------------------------------------------


def test_sort_default_and_valid_fields(client: TestClient) -> None:
    assert client.get("/__probe/sort").json() == {"field": "detected_at", "descending": True}
    assert client.get("/__probe/sort?sort=severity").json() == {"field": "severity", "descending": False}
    assert client.get("/__probe/sort?sort=-status").json() == {"field": "status", "descending": True}


@pytest.mark.parametrize(
    "value",
    [
        "password_hash",
        "severity;DROP TABLE users",
        "severity,status",
        "-",
        "",
        "SEVERITY",
        "--severity",
        "a" * 65,
    ],
)
def test_invalid_sort_fields_rejected_and_not_echoed(client: TestClient, value: str) -> None:
    r = client.get("/__probe/sort", params={"sort": value})
    assert_problem(r, 422, "Validation error")
    assert "DROP TABLE" not in r.text and "password_hash" not in r.text


def test_sort_default_must_be_allowed() -> None:
    with pytest.raises(ValueError):
        sort_param(SORT_FIELDS, "nope")


# --- 5/6/7: JSON body limit --------------------------------------------------------------------------------


def _json_text(n: int) -> bytes:
    return b'{"text":"' + b"a" * n + b'"}'


def test_oversized_json_by_content_length_is_413_problem_json() -> None:
    with make_client(max_json_body_bytes=1024) as c:
        r = c.post("/__probe/json", content=_json_text(2000), headers={"content-type": "application/json"})
    body = assert_problem(r, 413, "Payload too large")
    assert body["instance"] == "/__probe/json"
    assert r.headers["x-content-type-options"] == "nosniff"  # security headers wrap the guard's response


def test_json_body_at_the_limit_is_accepted_and_one_over_is_rejected() -> None:
    limit = 1024
    exact = _json_text(limit - len(_json_text(0)))
    assert len(exact) == limit
    with make_client(max_json_body_bytes=limit) as c:
        ok = c.post("/__probe/json", content=exact, headers={"content-type": "application/json"})
        over = c.post("/__probe/json", content=exact + b" ", headers={"content-type": "application/json"})
    assert ok.status_code == 200
    assert_problem(over, 413, "Payload too large")


def test_chunked_oversized_json_is_rejected() -> None:
    def chunks() -> Iterator[bytes]:
        yield b'{"text":"'
        for _ in range(50):
            yield b"a" * 100
        yield b'"}'

    with make_client(max_json_body_bytes=1024) as c:
        r = c.post("/__probe/json", content=chunks(), headers={"content-type": "application/json"})
        small = c.post(
            "/__probe/json",
            content=iter([b'{"text":', b'"ok"}']),
            headers={"content-type": "application/json"},
        )
    assert "content-length" not in r.request.headers  # really chunked
    assert_problem(r, 413, "Payload too large")
    assert small.status_code == 200 and small.json() == {"len": 2}


def test_json_with_charset_and_suffix_media_types_are_limited() -> None:
    with make_client(max_json_body_bytes=1024) as c:
        for ctype in ("application/json; charset=utf-8", "APPLICATION/JSON", "application/problem+json"):
            r = c.post("/__probe/raw", content=b"x" * 2000, headers={"content-type": ctype})
            assert r.status_code == 413, ctype


def test_non_json_requests_are_not_limited() -> None:
    with make_client(max_json_body_bytes=1024) as c:
        for ctype in ("text/plain", "application/octet-stream", "multipart/form-data; boundary=x"):
            r = c.post("/__probe/raw", content=b"x" * 5000, headers={"content-type": ctype})
            assert r.status_code == 200 and r.json() == {"len": 5000}, ctype
        assert c.post("/__probe/raw", content=b"x" * 5000).status_code == 200  # no content-type
        assert c.get("/__probe/lax").status_code == 200


def test_malformed_content_length_does_not_bypass_streaming_count() -> None:
    async def run() -> int:
        received = 0

        async def app(scope: Any, receive: Any, send: Any) -> None:
            nonlocal received
            while True:
                message = await receive()
                received += len(message.get("body", b""))
                if not message.get("more_body"):
                    break

        guarded = JSONBodyLimitMiddleware(app, max_bytes=1024)
        scope = {
            "type": "http",
            "method": "POST",
            "path": "/x",
            "headers": [(b"content-type", b"application/json"), (b"content-length", b"abc")],
        }
        sent = 0

        async def receive() -> dict[str, Any]:
            nonlocal sent
            sent += 100
            return {"type": "http.request", "body": b"a" * 100, "more_body": True}  # an endless stream

        async def send(_: Any) -> None:
            raise AssertionError("the guard must not send; the application never started a response")

        with pytest.raises(Exception) as exc:
            await guarded(scope, receive, send)
        assert getattr(exc.value, "status_code", None) == 413
        # Bounded: the guard stopped pulling once the limit was crossed (no unbounded buffering).
        assert sent <= 1024 + 100
        return received

    assert asyncio.run(run()) <= 1024


# --- 8/9/10: client IP -------------------------------------------------------------------------------------


def _ip(c: TestClient, **headers: str) -> str | None:
    return c.get("/__probe/ip", headers=headers).json()["ip"]  # type: ignore[no-any-return]


def test_xff_from_trusted_proxy_is_used() -> None:
    with make_client(trusted_proxy_cidrs=PROXY_NET, peer=(PROXY, 1)) as c:
        assert _ip(c, **{"X-Forwarded-For": "198.51.100.7"}) == "198.51.100.7"
        # Walk from the right, skipping trusted proxies: the client-supplied left part is not believed.
        assert _ip(c, **{"X-Forwarded-For": "1.2.3.4, 198.51.100.7, 172.18.0.9"}) == "198.51.100.7"
        assert _ip(c, **{"X-Forwarded-For": "2001:db8::1"}) == "2001:db8::1"
        assert _ip(c) == PROXY  # no header: the proxy itself


def test_xff_from_untrusted_peer_is_ignored() -> None:
    with make_client(trusted_proxy_cidrs=PROXY_NET, peer=("203.0.113.9", 1)) as c:
        assert _ip(c, **{"X-Forwarded-For": "198.51.100.7"}) == "203.0.113.9"


def test_empty_trust_list_trusts_nobody() -> None:
    with make_client(peer=(PROXY, 1)) as c:
        assert _ip(c, **{"X-Forwarded-For": "198.51.100.7"}) == PROXY


def test_ipv6_proxy_and_mapped_addresses() -> None:
    trusted = parse_trusted_proxies(["fd00::/16", "10.0.0.0/8"])
    assert resolve_client_ip("fd00::5", ["198.51.100.7"], trusted) == "198.51.100.7"
    assert resolve_client_ip("::ffff:10.1.2.3", ["198.51.100.7"], trusted) == "198.51.100.7"  # mapped v4 peer
    assert resolve_client_ip("2001:db8::9", ["198.51.100.7"], trusted) == "2001:db8::9"
    assert resolve_client_ip("10.1.2.3", ["::ffff:198.51.100.7"], trusted) == "198.51.100.7"
    assert (
        resolve_client_ip("10.1.2.3", ["10.9.9.9, 10.8.8.8"], trusted) == "10.9.9.9"
    )  # all trusted: leftmost


@pytest.mark.parametrize(
    "header",
    [
        "not-an-ip",
        "198.51.100.7:8080",
        "[2001:db8::1]:443",
        "999.1.1.1",
        "198.51.100.7, garbage",
        "198.51.100.7,,",
        ",",
        "198.51.100.7%eth0",
        "1.2.3.4; evil",
        "a" * 2000,
        ", ".join(["198.51.100.7"] * 25),
        "\u0661.2.3.4",
    ],
)
def test_malformed_forwarding_headers_fall_back_to_the_peer(header: str) -> None:
    trusted = parse_trusted_proxies([PROXY_NET])
    assert resolve_client_ip(PROXY, [header], trusted) == PROXY


def test_malformed_header_through_the_app_does_not_error() -> None:
    with make_client(trusted_proxy_cidrs=PROXY_NET, peer=(PROXY, 1)) as c:
        assert _ip(c, **{"X-Forwarded-For": "garbage"}) == PROXY
        r = c.get(
            "/__probe/ip", headers=[("X-Forwarded-For", "198.51.100.7"), ("X-Forwarded-For", "10.0.0.1")]
        )
        assert r.json()["ip"] == "10.0.0.1"  # multiple header lines are joined, rightmost untrusted wins


def test_missing_or_non_ip_peer_yields_none() -> None:
    trusted = parse_trusted_proxies([PROXY_NET])
    assert resolve_client_ip(None, ["198.51.100.7"], trusted) is None
    assert resolve_client_ip("testclient", ["198.51.100.7"], trusted) is None


# --- 11: rate limiting -------------------------------------------------------------------------------------


class FakeClock:
    def __init__(self, now: float) -> None:
        self.now = now

    def time(self) -> float:
        return self.now


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> FakeClock:
    fake = FakeClock(1_000_000.0)
    shim = SimpleNamespace(time=fake.time)
    monkeypatch.setattr("limits.storage.memory.time", shim)
    monkeypatch.setattr("app.core.ratelimit.time", shim)
    return fake


def test_rate_limit_429_is_problem_json_with_retry_after(clock: FakeClock) -> None:
    limiter.reset()
    with make_client() as c:
        assert c.get("/__probe/limited").status_code == 200
        assert c.get("/__probe/limited").status_code == 200
        r = c.get("/__probe/limited")
        body = assert_problem(r, 429, "Too many requests")
        assert r.headers["retry-after"] == "60"
        clock.now += 25
        assert c.get("/__probe/limited").headers["retry-after"] == "35"
        clock.now += 40  # window elapsed
        assert c.get("/__probe/limited").status_code == 200
    # No limiter internals or keys leak.
    text = r.text.lower()
    for leaked in ("per 1 minute", "2/minute", "203.0.113.9", "limiter", "key"):
        assert leaked not in text
    assert set(body) <= {"type", "title", "status", "instance", "request_id", "detail"}
    limiter.reset()


def test_rate_limit_is_per_client_ip_behind_a_trusted_proxy(clock: FakeClock) -> None:
    limiter.reset()
    with make_client(trusted_proxy_cidrs=PROXY_NET, peer=(PROXY, 1)) as c:
        for _ in range(2):
            assert c.get("/__probe/limited", headers={"X-Forwarded-For": "198.51.100.1"}).status_code == 200
        assert c.get("/__probe/limited", headers={"X-Forwarded-For": "198.51.100.1"}).status_code == 429
        assert c.get("/__probe/limited", headers={"X-Forwarded-For": "198.51.100.2"}).status_code == 200
    limiter.reset()


def test_spoofed_xff_from_untrusted_peer_cannot_evade_the_limit(clock: FakeClock) -> None:
    limiter.reset()
    with make_client(trusted_proxy_cidrs=PROXY_NET, peer=("203.0.113.9", 1)) as c:
        codes = [
            c.get("/__probe/limited", headers={"X-Forwarded-For": f"198.51.100.{i}"}).status_code
            for i in range(4)
        ]
    assert codes == [200, 200, 429, 429]
    limiter.reset()


def test_retry_after_is_omitted_when_stats_unavailable(
    clock: FakeClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    limiter.reset()

    def broken(*_: Any, **__: Any) -> Any:
        raise RuntimeError("storage down")

    with make_client() as c:
        c.get("/__probe/limited")
        c.get("/__probe/limited")
        monkeypatch.setattr(limiter.limiter, "get_window_stats", broken)
        r = c.get("/__probe/limited")
    assert_problem(r, 429, "Too many requests")
    assert "retry-after" not in r.headers
    limiter.reset()


def test_retry_after_value_is_a_positive_integer(clock: FakeClock) -> None:
    limiter.reset()
    with make_client() as c:
        c.get("/__probe/limited")
        c.get("/__probe/limited")
        clock.now += 59.2
        value = c.get("/__probe/limited").headers["retry-after"]
    assert value.isdigit() and int(value) == math.ceil(60 - 59.2) == 1
    limiter.reset()


# --- 12: existing handlers and behaviour stay compatible ---------------------------------------------------


@pytest.mark.parametrize(
    ("code", "title"), [(409, "Conflict"), (413, "Payload too large"), (429, "Too many requests")]
)
def test_titles_for_409_413_429(client: TestClient, code: int, title: str) -> None:
    r = client.get(f"/__probe/raise/{code}")
    body = assert_problem(r, code, title)
    assert body["detail"] == "probe" and r.headers["x-probe"] == "1"  # headers preserved


def test_existing_error_conventions_unchanged(client: TestClient) -> None:
    assert_problem(client.get("/api/v1/nope"), 404, "Not found")
    assert_problem(client.post("/api/v1/system/health"), 405, "Method not allowed")
    r = client.get("/__probe/boom")
    assert r.status_code == 500 and r.headers["content-type"].startswith("application/problem+json")
    body = r.json()
    assert body["title"] == "Internal server error" and "detail" not in body  # unchanged: no internals leaked
    assert "secret internal detail" not in r.text
    health = client.get("/api/v1/system/health")
    assert health.status_code == 200 and health.json()["status"] == "ok"
    assert client.get("/api/v1/system/health?unknown=1").status_code == 200  # health stays lenient


def test_app_wiring(client: TestClient) -> None:
    state = client.app.state  # type: ignore[attr-defined]
    assert state.limiter is limiter
    assert state.trusted_proxies == ()
