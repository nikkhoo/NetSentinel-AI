"""F5: process-wide Argon2 concurrency limit, overload rejection, 503 mapping (no production endpoint)."""

from __future__ import annotations

import asyncio
import contextlib
import threading
import time
from collections.abc import Iterator

import pytest
from app.core.errors import register_exception_handlers
from app.main import create_app
from app.security import capacity, passwords
from app.security.capacity import Argon2CapacityError, Argon2Limiter, configure_limiter, get_limiter
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import FastAPI
from fastapi.testclient import TestClient
from ns_testsupport import make_settings

WAIT = 10.0
# Shape-valid encoded hash (16-byte salt, 32-byte output) so the stored-hash cost guard lets it through.
WELL_FORMED_HASH = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHRzb21lc2FsdA$" + "A" * 43


def _until(predicate, timeout: float = WAIT) -> None:  # type: ignore[no-untyped-def]
    """Poll a state predicate (not a timing assertion): fail only if it never becomes true."""
    deadline = time.monotonic() + timeout
    while not predicate():
        assert time.monotonic() < deadline, "condition not reached"
        time.sleep(0.005)


@pytest.fixture(autouse=True)
def _fresh_limiter() -> Iterator[None]:
    capacity.reset_limiter()
    passwords.reset_dummy_verification()
    yield
    capacity.reset_limiter()
    passwords.reset_dummy_verification()  # tests here plant stub dummy hashes; never leak them


class GatedHasher:
    """Stub hasher: operations block on `release` so tests control exactly when permits free up."""

    def __init__(self, outcome: BaseException | None = None) -> None:
        self.release = threading.Event()
        self.lock = threading.Lock()
        self.running = 0
        self.max_running = 0
        self.entered = threading.Semaphore(0)
        self.outcome = outcome
        self.calls: list[str] = []

    def _op(self, name: str, result):  # type: ignore[no-untyped-def]
        with self.lock:
            self.running += 1
            self.max_running = max(self.max_running, self.running)
            self.calls.append(name)
        self.entered.release()
        try:
            assert self.release.wait(WAIT)
            if self.outcome is not None:
                raise self.outcome
            return result
        finally:
            with self.lock:
                self.running -= 1

    def hash(self, password: str) -> str:
        return self._op("hash", "$argon2id$v=19$m=65536,t=3,p=4$stub")

    def verify(self, hash_: str, password: str) -> bool:
        return self._op("verify", True)

    def check_needs_rehash(self, hash_: str) -> bool:
        return False


def _spawn(fn, *args):  # type: ignore[no-untyped-def]
    out: dict[str, object] = {}

    def run() -> None:
        try:
            out["value"] = fn(*args)
        except BaseException as exc:
            out["error"] = exc

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t, out


# --- limiter unit behaviour -------------------------------------------------------------------------------


def test_limiter_validates_parameters() -> None:
    for bad in [(0, 1, 1.0), (1, -1, 1.0), (1, 1, -0.1), (1, 1, 301.0)]:
        with pytest.raises(ValueError):
            Argon2Limiter(*bad)


def test_never_exceeds_max_concurrent_and_rejects_overflow_immediately() -> None:
    limiter = Argon2Limiter(2, 0, 5.0)  # no waiting room: overflow must be rejected at once
    gate = threading.Event()
    inside = threading.Semaphore(0)

    def hold() -> None:
        with limiter.permit():
            inside.release()
            assert gate.wait(WAIT)

    threads = [threading.Thread(target=hold, daemon=True) for _ in range(2)]
    for t in threads:
        t.start()
    assert inside.acquire(timeout=WAIT) and inside.acquire(timeout=WAIT)
    assert limiter.active == 2
    with pytest.raises(Argon2CapacityError) as info, limiter.permit():
        pass
    assert info.value.retry_after_seconds >= 1
    assert limiter.active == 2 and limiter.waiting == 0
    gate.set()
    for t in threads:
        t.join(WAIT)
    assert limiter.active == 0
    with limiter.permit():  # capacity is back
        assert limiter.active == 1


def test_waiters_are_bounded_and_time_out() -> None:
    limiter = Argon2Limiter(1, 1, 0.05)
    gate = threading.Event()
    inside = threading.Event()

    def hold() -> None:
        with limiter.permit():
            inside.set()
            assert gate.wait(WAIT)

    holder = threading.Thread(target=hold, daemon=True)
    holder.start()
    assert inside.wait(WAIT)
    # One waiter is allowed, and times out (bounded wait, no unbounded blocking).
    with pytest.raises(Argon2CapacityError), limiter.permit():
        pass
    assert limiter.waiting == 0
    gate.set()
    holder.join(WAIT)


def test_waiting_room_is_capped() -> None:
    limiter = Argon2Limiter(1, 2, 30.0)
    gate = threading.Event()
    inside = threading.Event()

    def hold() -> None:
        with limiter.permit():
            inside.set()
            assert gate.wait(WAIT)

    holder = threading.Thread(target=hold, daemon=True)
    holder.start()
    assert inside.wait(WAIT)
    results: list[object] = []

    def wait_for_permit() -> None:
        try:
            with limiter.permit():
                results.append("ok")
        except Argon2CapacityError:
            results.append("rejected")

    waiters = [threading.Thread(target=wait_for_permit, daemon=True) for _ in range(2)]
    for w in waiters:
        w.start()
    _until(lambda: limiter.waiting == 2)
    with pytest.raises(Argon2CapacityError), limiter.permit():  # third waiter: room is full, instant reject
        pass
    assert limiter.waiting == 2
    gate.set()
    for w in waiters:
        w.join(WAIT)
    holder.join(WAIT)
    assert results == ["ok", "ok"]
    assert limiter.active == 0 and limiter.waiting == 0


def test_permit_released_on_success_and_on_every_exception_kind() -> None:
    limiter = Argon2Limiter(1, 0, 0.0)

    with limiter.permit():
        assert limiter.active == 1
    assert limiter.active == 0

    for exc in (
        ValueError("x"),
        RuntimeError("y"),
        KeyboardInterrupt(),
        asyncio.CancelledError(),
        SystemExit(1),
    ):
        with pytest.raises(type(exc)), limiter.permit():
            raise exc
        assert limiter.active == 0
        with limiter.permit():  # a leaked permit would make this raise Argon2CapacityError
            pass


def test_capacity_error_is_generic() -> None:
    err = Argon2CapacityError(0)
    assert err.retry_after_seconds == 1
    assert str(err) == "password hashing capacity exhausted"
    assert Argon2CapacityError(7).retry_after_seconds == 7


# --- process-wide sharing ---------------------------------------------------------------------------------


def test_limiter_is_process_wide_and_configure_is_idempotent() -> None:
    a = configure_limiter(3, 4, 1.5)
    assert configure_limiter(3, 4, 1.5) is a
    assert get_limiter() is a
    b = configure_limiter(1, 0, 1.0)
    assert b is not a and get_limiter() is b


def test_create_app_calls_share_one_limiter_with_settings_applied() -> None:
    settings = make_settings(
        argon2_max_concurrency=3, argon2_max_waiting=5, argon2_acquire_timeout_seconds=1.5
    )
    with TestClient(create_app(settings)):
        first = get_limiter()
        assert first.settings() == (3, 5, 1.5)
    with TestClient(create_app(settings)):
        assert get_limiter() is first


def test_hash_verify_and_dummy_share_the_same_capacity(monkeypatch: pytest.MonkeyPatch) -> None:
    configure_limiter(2, 0, 0.0)
    stub = GatedHasher()
    monkeypatch.setattr(passwords, "_HASHER", stub)
    passwords.reset_dummy_verification()
    passwords._dummy_hash_value = "$argon2id$v=19$m=65536,t=3,p=4$cached"  # dummy hash exists; verify only

    t1, o1 = _spawn(passwords.hash_password, "a-long-enough-password")
    t2, o2 = _spawn(passwords.verify_password, WELL_FORMED_HASH, "a-long-enough-password")
    assert stub.entered.acquire(timeout=WAIT) and stub.entered.acquire(timeout=WAIT)
    # Both permits are taken by one hash and one verify: dummy verify, hash and verify are all rejected.
    for call in (
        lambda: passwords.dummy_verify(),
        lambda: passwords.hash_password("another-long-password"),
        lambda: passwords.verify_password(WELL_FORMED_HASH, "x" * 12),
    ):
        with pytest.raises(Argon2CapacityError):
            call()
    assert stub.max_running == 2
    stub.release.set()
    t1.join(WAIT)
    t2.join(WAIT)
    assert o1.get("value") and o2.get("value") is True
    passwords.dummy_verify()  # capacity is back


def test_early_rejections_take_no_permit() -> None:
    configure_limiter(1, 0, 0.0)
    with get_limiter().permit():  # all capacity in use
        assert passwords.verify_password("not-an-argon-hash", "a-long-enough-password") is False
        assert passwords.verify_password("$argon2id$v=19$x", "x" * 100_000) is False
        with pytest.raises(passwords.PasswordTooLongError):
            passwords.hash_password("x" * 100_000)


@pytest.mark.parametrize(
    "exc",
    [
        VerifyMismatchError(),
        VerificationError(),
        InvalidHashError(),
        RuntimeError("boom"),
        UnicodeEncodeError("utf-8", "", 0, 1, "r"),
    ],
)
def test_permit_released_when_the_hasher_raises(monkeypatch: pytest.MonkeyPatch, exc: BaseException) -> None:
    configure_limiter(1, 0, 0.0)
    stub = GatedHasher(outcome=exc)
    stub.release.set()
    monkeypatch.setattr(passwords, "_HASHER", stub)
    stored = WELL_FORMED_HASH
    for _ in range(2):  # a leaked permit would reject the second round
        with contextlib.suppress(Exception):  # only the permit accounting is under test
            passwords.verify_password(stored, "a-long-enough-password")
        with contextlib.suppress(Exception):  # only the permit accounting is under test
            passwords.hash_password("a-long-enough-password")
        assert get_limiter().active == 0


# --- HTTP boundary (scratch probe routes only) ------------------------------------------------------------


def _probe_app(max_concurrent: int = 1) -> FastAPI:
    app = FastAPI()
    register_exception_handlers(app)
    configure_limiter(max_concurrent, 0, 0.0)

    @app.get("/probe/capacity")
    def capacity_probe() -> None:
        raise Argon2CapacityError(3)

    @app.get("/probe/hash")
    def hash_probe() -> dict[str, str]:
        return {"hash": passwords.hash_password("a-long-enough-password")[:9]}

    @app.get("/probe/other")
    def other_probe() -> None:
        raise RuntimeError("secret internal detail")

    return app


def test_capacity_error_maps_to_503_with_retry_after() -> None:
    client = TestClient(_probe_app(), raise_server_exceptions=False)
    r = client.get("/probe/capacity")
    assert r.status_code == 503
    assert r.headers["retry-after"] == "3"
    assert r.headers["content-type"].startswith("application/problem+json")
    body = r.json()
    assert body["status"] == 503 and body["title"] == "Service unavailable"
    assert body["detail"] == "The server is busy. Please retry shortly."
    assert "argon2" not in r.text.lower() and "hash" not in r.text.lower()


def test_real_exhaustion_maps_to_503_and_recovers() -> None:
    client = TestClient(_probe_app(), raise_server_exceptions=False)
    assert client.get("/probe/hash").status_code == 200
    with get_limiter().permit():
        r = client.get("/probe/hash")
    assert r.status_code == 503 and int(r.headers["retry-after"]) >= 1
    assert client.get("/probe/hash").status_code == 200


def test_other_exceptions_still_map_to_generic_500() -> None:
    r = TestClient(_probe_app(), raise_server_exceptions=False).get("/probe/other")
    assert r.status_code == 500 and "secret internal detail" not in r.text


# --- async: event loop stays free, no deadlock, cancellation releases -------------------------------------


def test_event_loop_stays_responsive_while_waiting_for_capacity(monkeypatch: pytest.MonkeyPatch) -> None:
    configure_limiter(1, 4, 30.0)
    stub = GatedHasher()
    monkeypatch.setattr(passwords, "_HASHER", stub)

    async def main() -> list[object]:
        first = asyncio.ensure_future(passwords.hash_password_async("a-long-enough-password"))
        assert await asyncio.to_thread(stub.entered.acquire, True, WAIT)
        second = asyncio.ensure_future(passwords.hash_password_async("a-long-enough-password"))
        while get_limiter().waiting < 1:  # second is blocked in a worker thread, not on the loop
            await asyncio.sleep(0)
        ticks = 0
        for _ in range(5):  # the loop keeps running other work meanwhile
            await asyncio.sleep(0)
            ticks += 1
        assert ticks == 5 and not second.done()
        stub.release.set()
        return await asyncio.gather(first, second)

    results = asyncio.run(main())
    assert len(results) == 2 and stub.max_running == 1 and get_limiter().active == 0


def test_gathered_operations_with_limit_one_do_not_deadlock(monkeypatch: pytest.MonkeyPatch) -> None:
    configure_limiter(1, 16, 30.0)
    stub = GatedHasher()
    stub.release.set()
    monkeypatch.setattr(passwords, "_HASHER", stub)

    async def main() -> list[str]:
        return list(
            await asyncio.gather(*(passwords.hash_password_async("a-long-enough-password") for _ in range(8)))
        )

    assert len(asyncio.run(asyncio.wait_for(main(), WAIT))) == 8
    assert stub.max_running == 1 and get_limiter().active == 0


def test_cancelled_waiter_releases_its_permit_when_the_thread_finishes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    configure_limiter(1, 0, 0.0)
    stub = GatedHasher()
    monkeypatch.setattr(passwords, "_HASHER", stub)

    async def main() -> None:
        task = asyncio.ensure_future(passwords.hash_password_async("a-long-enough-password"))
        assert await asyncio.to_thread(stub.entered.acquire, True, WAIT)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        stub.release.set()
        while get_limiter().active:  # the worker thread finishes and frees the permit in `finally`
            await asyncio.sleep(0.001)

    asyncio.run(asyncio.wait_for(main(), WAIT))
    with get_limiter().permit():
        pass


# --- configuration and Compose ----------------------------------------------------------------------------


def test_settings_defaults_and_bounds() -> None:
    from pydantic import ValidationError

    s = make_settings()
    assert (s.argon2_max_concurrency, s.argon2_max_waiting, s.argon2_acquire_timeout_seconds) == (2, 8, 2.0)
    for bad in (
        {"argon2_max_concurrency": 0},
        {"argon2_max_concurrency": 33},
        {"argon2_max_waiting": -1},
        {"argon2_acquire_timeout_seconds": -1},
        {"argon2_acquire_timeout_seconds": 31},
    ):
        with pytest.raises(ValidationError):
            make_settings(**bad)


def test_compose_backend_has_memory_limit_and_passes_argon2_settings() -> None:
    from pathlib import Path

    import yaml

    compose = yaml.safe_load((Path(__file__).resolve().parents[2] / "docker-compose.yml").read_text())
    backend = compose["services"]["backend"]
    assert backend["mem_limit"] == backend["memswap_limit"] == "${BACKEND_MEM_LIMIT:-768m}"
    env = backend["environment"]
    for name in ("ARGON2_MAX_CONCURRENCY", "ARGON2_MAX_WAITING", "ARGON2_ACQUIRE_TIMEOUT_SECONDS"):
        assert name in env
