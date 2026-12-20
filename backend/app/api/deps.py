"""Reusable FastAPI dependencies: pagination, strict query parameters, sorting, client IP."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Annotated

from fastapi import Depends, Query, Request
from fastapi.dependencies.models import Dependant
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute

from app.core.client_ip import client_ip_from_request
from app.schemas.common import DEFAULT_PAGE_SIZE, MAX_PAGE, MAX_PAGE_SIZE, PageParams, SortParam


def pagination_params(
    page: Annotated[int, Query(ge=1, le=MAX_PAGE)] = 1,
    page_size: Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE)] = DEFAULT_PAGE_SIZE,
) -> PageParams:
    return PageParams(page=page, page_size=page_size)


def _collect_query_names(dependant: Dependant, into: set[str]) -> None:
    into.update(param.alias for param in dependant.query_params)
    for sub in dependant.dependencies:
        _collect_query_names(sub, into)


def _declared_query_names(request: Request) -> set[str]:
    """Names of every query parameter the matched route (and its sub-dependencies) declares."""
    route = request.scope.get("route")
    if not isinstance(route, APIRoute):
        return set()
    names: set[str] = set()
    _collect_query_names(route.dependant, names)
    return names


def reject_unknown_query_params(request: Request) -> None:
    """Fail with 422 (listing every offending name) when a query parameter is not declared by the route.

    FastAPI silently ignores unknown query parameters, so typos such as `?pagesize=5` would otherwise return
    unfiltered data. Use as a route or router dependency:
    `dependencies=[Depends(reject_unknown_query_params)]`.
    """
    allowed = _declared_query_names(request)
    unknown = sorted({name for name in request.query_params if name not in allowed})
    if unknown:
        raise RequestValidationError(
            [
                {"type": "extra_forbidden", "loc": ("query", name), "msg": "Unknown query parameter"}
                for name in unknown
            ]
        )


def sort_param(
    allowed: Sequence[str], default: str, *, default_descending: bool = True
) -> Callable[..., SortParam]:
    """Build a dependency that parses `?sort=field` / `?sort=-field` against an explicit allow-list.

    The returned `SortParam.field` is always one of `allowed`; callers must map it to a column through an
    explicit dictionary and never interpolate it into SQL.
    """
    allowed_set = frozenset(allowed)
    if default not in allowed_set:
        raise ValueError("default sort field must be in the allow-list")

    def dependency(sort: Annotated[str | None, Query(max_length=64)] = None) -> SortParam:
        if sort is None:
            return SortParam(field=default, descending=default_descending)
        descending = sort.startswith("-")
        name = sort[1:] if descending else sort
        if name not in allowed_set:
            raise RequestValidationError(
                [
                    {
                        "type": "enum",
                        "loc": ("query", "sort"),
                        "msg": "Invalid sort field; allowed: " + ", ".join(sorted(allowed_set)),
                    }
                ]
            )
        return SortParam(field=name, descending=descending)

    return dependency


def client_ip(request: Request) -> str | None:
    """Client IP per D-028: X-Forwarded-For is used only when the direct peer is a trusted proxy."""
    return client_ip_from_request(request)


PageDep = Annotated[PageParams, Depends(pagination_params)]
ClientIpDep = Annotated[str | None, Depends(client_ip)]
