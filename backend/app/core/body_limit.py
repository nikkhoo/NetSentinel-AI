"""ASGI guard that bounds the size of JSON request bodies (setting MAX_JSON_BODY_BYTES).

* Only JSON requests (`application/json`, `application/*+json`) are limited; other content types pass
  untouched.
* A declared Content-Length over the limit is rejected before any body byte is read.
* Otherwise bytes are counted as they stream in (chunked bodies included). Nothing is buffered here; the
  application sees at most `limit` bytes plus the chunk that crossed the limit, and the read then fails
  with 413.
* If the application has already started its response when the limit is crossed, the error cannot change the
  status any more and the connection is simply aborted by the exception. That only affects streaming handlers.
"""

from __future__ import annotations

from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.errors import problem_response

_DETAIL = "JSON request body exceeds the allowed size"


def _is_json(content_type: bytes | None) -> bool:
    if not content_type:
        return False
    media = content_type.split(b";", 1)[0].strip().lower()
    return media == b"application/json" or (media.startswith(b"application/") and media.endswith(b"+json"))


class JSONBodyLimitMiddleware:
    def __init__(self, app: ASGIApp, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        if not _is_json(headers.get(b"content-type")):
            await self.app(scope, receive, send)
            return

        declared = headers.get(b"content-length")
        if declared is not None and declared.isdigit() and int(declared) > self.max_bytes:
            response = problem_response(Request(scope), 413, "Payload too large", _DETAIL)
            await response(scope, receive, send)
            return

        received = 0

        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    raise HTTPException(status_code=413, detail=_DETAIL)
            return message

        await self.app(scope, limited_receive, send)
