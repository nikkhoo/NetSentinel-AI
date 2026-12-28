"""Process-wide concurrency limit for expensive Argon2 operations (F5; DECISIONS.md D-006, D-024).

Why: one Argon2id operation of the project's profile (RFC 9106 low-memory: m=64 MiB, t=3, p=4) reserves 64 MiB
and four threads. Unlimited concurrent logins, password changes or user creations could therefore exhaust the
container's memory or CPU long before any request-rate limit helps.

Execution model: request handlers run in a worker-thread pool (sync routes, or ``run_in_threadpool`` for async
ones) and Argon2 itself is a blocking C call, so the limiter is a **threading** primitive that is only ever
waited on inside a worker thread, never on the event loop. Waiting is bounded twice, so overload cannot
accumulate threads or memory:

- at most ``max_concurrent`` operations run at once;
- at most ``max_waiting`` further callers may wait, each for at most ``acquire_timeout_seconds``;
- anyone else is rejected at once with ``Argon2CapacityError`` (HTTP: 503 with ``Retry-After``).

One limiter is shared by the whole process (module-level, lazily created or configured at application
startup), never one per request. Hashing, verification and the dummy verification all use the same permits.
A permit is a context manager, so it is released on success, mismatch and every exception, including
``BaseException`` and thread completion after the awaiting task was cancelled.

This module knows nothing of HTTP, settings or the database. It does not touch the in-memory request rate
limiter (``app.core.ratelimit``), which keeps its semantics.
"""

from __future__ import annotations

import math
import threading
from collections.abc import Iterator
from contextlib import AbstractContextManager, contextmanager
from typing import Final

DEFAULT_MAX_CONCURRENT: Final = 2
DEFAULT_MAX_WAITING: Final = 8
DEFAULT_ACQUIRE_TIMEOUT_SECONDS: Final = 2.0


class Argon2CapacityError(RuntimeError):
    """All Argon2 permits are in use and the waiting room is full or the bounded wait timed out.

    The message is generic on purpose (nothing about the account, password or hash). The HTTP contract is
    503 with ``Retry-After: <retry_after_seconds>``; ``app.core.errors`` registers that mapping.
    """

    def __init__(self, retry_after_seconds: int = 1) -> None:
        super().__init__("password hashing capacity exhausted")
        self.retry_after_seconds = max(1, int(retry_after_seconds))


class Argon2Limiter:
    def __init__(self, max_concurrent: int, max_waiting: int, acquire_timeout_seconds: float) -> None:
        if max_concurrent < 1:
            raise ValueError("max_concurrent must be at least 1")
        if max_waiting < 0:
            raise ValueError("max_waiting must not be negative")
        if not (0 <= acquire_timeout_seconds <= 300):
            raise ValueError("acquire_timeout_seconds must be between 0 and 300")
        self.max_concurrent = max_concurrent
        self.max_waiting = max_waiting
        self.acquire_timeout_seconds = float(acquire_timeout_seconds)
        self.retry_after_seconds = max(1, math.ceil(self.acquire_timeout_seconds))
        self._permits = threading.BoundedSemaphore(max_concurrent)
        self._lock = threading.Lock()
        self._active = 0
        self._waiting = 0

    @property
    def active(self) -> int:
        with self._lock:
            return self._active

    @property
    def waiting(self) -> int:
        with self._lock:
            return self._waiting

    def settings(self) -> tuple[int, int, float]:
        return (self.max_concurrent, self.max_waiting, self.acquire_timeout_seconds)

    def _reject(self) -> Argon2CapacityError:
        return Argon2CapacityError(self.retry_after_seconds)

    def _acquire(self) -> None:
        if not self._permits.acquire(blocking=False):
            with self._lock:
                if self._waiting >= self.max_waiting or self.acquire_timeout_seconds == 0:
                    raise self._reject()
                self._waiting += 1
            try:
                acquired = self._permits.acquire(timeout=self.acquire_timeout_seconds)
            finally:
                with self._lock:
                    self._waiting -= 1
            if not acquired:
                raise self._reject()
        with self._lock:
            self._active += 1

    def _release(self) -> None:
        with self._lock:
            self._active -= 1
        self._permits.release()

    @contextmanager
    def permit(self) -> Iterator[None]:
        """Hold one Argon2 permit for the body; raises ``Argon2CapacityError`` if none can be had in time."""
        self._acquire()
        try:
            yield
        finally:
            self._release()


_limiter: Argon2Limiter | None = None
_limiter_lock = threading.Lock()


def get_limiter() -> Argon2Limiter:
    """The process-wide limiter (created with the defaults if the application has not configured it)."""
    global _limiter
    limiter = _limiter
    if limiter is None:
        with _limiter_lock:
            if _limiter is None:
                _limiter = Argon2Limiter(
                    DEFAULT_MAX_CONCURRENT, DEFAULT_MAX_WAITING, DEFAULT_ACQUIRE_TIMEOUT_SECONDS
                )
            limiter = _limiter
    return limiter


def configure_limiter(max_concurrent: int, max_waiting: int, acquire_timeout_seconds: float) -> Argon2Limiter:
    """Set the process-wide limits (called once at application startup).

    Identical settings keep the existing limiter, so many ``create_app`` calls in one process share one
    limiter. Different settings replace it: operations already running release their permit to the limiter
    they took it from, so the process may briefly exceed the new limit while they finish. Operators change
    these values with the environment and a restart, not at run time.
    """
    global _limiter
    wanted = (max_concurrent, max_waiting, float(acquire_timeout_seconds))
    with _limiter_lock:
        if _limiter is not None and _limiter.settings() == wanted:
            return _limiter
        _limiter = Argon2Limiter(*wanted)
        return _limiter


def reset_limiter() -> None:
    """Drop the process-wide limiter (test hook; the next use recreates it with the defaults)."""
    global _limiter
    with _limiter_lock:
        _limiter = None


def argon2_permit() -> AbstractContextManager[None]:
    """Shortcut: a permit from the process-wide limiter."""
    return get_limiter().permit()
