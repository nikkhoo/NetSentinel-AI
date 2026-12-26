"""Route-table security checker (BC-T6, D-027). Imported by tests and by the negative demonstrations.

It deliberately avoids FastAPI internals. FastAPI >= 0.16x keeps included routers opaque in ``app.routes``, so
the primary evidence is the public OpenAPI document plus real unauthenticated requests:

Layer 1 (OpenAPI): every operation is *either* protected (carries ``security``) *or* explicitly public
    (``x-ns-public``), never both and never neither; public operations must be on the independent literal
    allow-list below; the health and readiness routes must always be present.
Layer 2 (behavioural): each non-public operation really answers an unauthenticated request with 401 and
    ``WWW-Authenticate: Bearer``; each public one answers with neither 401 nor 403.
Layer 3 (non-OpenAPI routes): the plain routes registered on the application itself (the framework's docs
    routes) must be exactly the expected set. Routes hidden *inside* included routers cannot be enumerated
    through a public API, which is why ``find_hidden_route_constructs`` bans the constructs that create them.
"""

from __future__ import annotations

import ast
import uuid
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient

PUBLIC_MARKER = "x-ns-public"
HTTP_METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}

# Independent of the markers in the code: a marker alone can never exempt a route.
PUBLIC_ALLOW_LIST = {
    ("get", "/api/v1/system/health"),
    ("get", "/api/v1/system/ready"),
    ("post", "/api/v1/auth/login"),  # reserved for BC-T7; not implemented yet
    ("post", "/api/v1/auth/refresh"),  # reserved for BC-T7; not implemented yet
}
REQUIRED_PUBLIC = {("get", "/api/v1/system/health"), ("get", "/api/v1/system/ready")}
# Authenticated routes a must-change-password user may still call (none registered yet in BC-T6).
SELF_SERVICE_ALLOWED = {
    ("get", "/api/v1/auth/me"),
    ("post", "/api/v1/auth/change-password"),
    ("post", "/api/v1/auth/logout"),
    ("get", "/api/v1/probe-self/me"),  # test-only probe, mirrors the self-service router
}
# Plain Starlette routes FastAPI registers itself when docs are enabled (outside OpenAPI).
DOCS_ROUTES = {"/api/v1/openapi.json", "/api/v1/docs", "/docs/oauth2-redirect"}


def operations(app: FastAPI) -> list[tuple[str, str, dict[str, Any]]]:
    schema = app.openapi()
    return [
        (method, path, op)
        for path, item in schema["paths"].items()
        for method, op in item.items()
        if method in HTTP_METHODS
    ]


def _fill_path(path: str, op: dict[str, Any]) -> str:
    url = path
    for param in op.get("parameters", []):
        if param.get("in") != "path":
            continue
        schema = param.get("schema", {})
        value = (
            "1"
            if schema.get("type") == "integer"
            else str(uuid.uuid4())
            if schema.get("format") == "uuid"
            else "x"
        )
        url = url.replace("{" + param["name"] + "}", value)
    return url


def find_route_violations(app: FastAPI, *, docs_enabled: bool) -> list[str]:
    problems: list[str] = []
    ops = operations(app)
    marked: set[tuple[str, str]] = set()

    for method, path, op in ops:
        public = op.get(PUBLIC_MARKER) is True
        secured = bool(op.get("security"))
        if public and secured:
            problems.append(f"{method.upper()} {path}: marked public but also requires authentication")
        elif not public and not secured:
            problems.append(f"{method.upper()} {path}: neither protected nor marked public")
        if public:
            marked.add((method, path))
            if (method, path) not in PUBLIC_ALLOW_LIST:
                problems.append(f"{method.upper()} {path}: public marker outside the allow-list")
    for method, path in sorted(REQUIRED_PUBLIC - marked):
        problems.append(f"{method.upper()} {path}: required public route is missing or not marked public")

    client = TestClient(app, raise_server_exceptions=False)
    for method, path, op in ops:
        url = _fill_path(path, op)
        response = client.request(method.upper(), url)
        if op.get(PUBLIC_MARKER) is True:
            if response.status_code in {401, 403}:
                problems.append(f"{method.upper()} {path}: public route answered {response.status_code}")
        elif response.status_code != 401 or response.headers.get("www-authenticate") != "Bearer":
            problems.append(
                f"{method.upper()} {path}: unauthenticated request got {response.status_code}, "
                "expected 401 + Bearer"
            )

    top_level = {r.path for r in app.routes if isinstance(getattr(r, "path", None), str)}
    expected = DOCS_ROUTES if docs_enabled else set()
    for extra in sorted(top_level - expected):
        problems.append(f"{extra}: unexpected route outside OpenAPI")
    for missing in sorted(expected - top_level):
        problems.append(f"{missing}: expected framework route is missing")
    return problems


_FORBIDDEN_CALLS = {
    "websocket": "WebSocket route registration",
    "websocket_route": "WebSocket route registration",
    "add_websocket_route": "WebSocket route registration",
    "add_api_websocket_route": "WebSocket route registration",
    "mount": "mount(...)",
}
_FORBIDDEN_NAMES = {"WebSocketRoute", "APIWebSocketRoute", "Mount"}


def find_hidden_route_constructs(source: str, filename: str = "<source>") -> list[str]:
    """Constructs that create routes the OpenAPI-based checks cannot see (see the module docstring)."""
    found: list[str] = []
    for node in ast.walk(ast.parse(source, filename=filename)):
        line = getattr(node, "lineno", 0)
        if isinstance(node, ast.keyword) and node.arg == "include_in_schema":
            if isinstance(node.value, ast.Constant) and node.value.value is False:
                found.append(f"{filename}:{line}: include_in_schema=False")
        elif isinstance(node, ast.Call):
            func = node.func
            name = (
                func.attr
                if isinstance(func, ast.Attribute)
                else func.id
                if isinstance(func, ast.Name)
                else ""
            )
            if name in _FORBIDDEN_CALLS:
                found.append(f"{filename}:{line}: {_FORBIDDEN_CALLS[name]}")
            elif name in _FORBIDDEN_NAMES:
                found.append(f"{filename}:{line}: {name}(...)")
    return found


def scan_tree(root: Path) -> list[str]:
    problems: list[str] = []
    for path in sorted(root.rglob("*.py")):
        problems += find_hidden_route_constructs(path.read_text(encoding="utf-8"), str(path))
    return problems
