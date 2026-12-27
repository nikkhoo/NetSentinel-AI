"""F3: dummy-verification warm-up at startup, once per process, safe under concurrency and failure."""

from __future__ import annotations

import logging
import os
import subprocess
import sys
import threading
from collections.abc import Iterator

import pytest
from app.main import create_app
from app.security import capacity, passwords
from fastapi.testclient import TestClient
from ns_testsupport import make_settings

PROFILE = "$argon2id$v=19$m=65536,t=3,p=4$"


class Spy:
    def __init__(self, real, fail_hash: bool = False) -> None:  # type: ignore[no-untyped-def]
        self.real = real
        self.fail_hash = fail_hash
        self.hashes: list[str] = []
        self.verifies: list[tuple[str, str]] = []
        self.lock = threading.Lock()

    def hash(self, password: str) -> str:
        if self.fail_hash:
            raise RuntimeError("boom with secret-detail")
        out = self.real.hash(password)
        with self.lock:
            self.hashes.append(out)
        return out

    def verify(self, hash_: str, password: str) -> bool:
        with self.lock:
            self.verifies.append((hash_, password))
        return self.real.verify(hash_, password)

    def check_needs_rehash(self, hash_: str) -> bool:
        return self.real.check_needs_rehash(hash_)


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    capacity.reset_limiter()
    passwords.reset_dummy_verification()
    yield
    passwords.reset_dummy_verification()
    capacity.reset_limiter()


@pytest.fixture
def spy(monkeypatch: pytest.MonkeyPatch) -> Spy:
    s = Spy(passwords._HASHER)
    monkeypatch.setattr(passwords, "_HASHER", s)
    return s


def test_no_dummy_hash_is_generated_at_import_time() -> None:
    code = (
        "from app.security import passwords; "
        "assert passwords._dummy_hash_value is None and not passwords.dummy_verification_ready()"
    )
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}
    result = subprocess.run(  # noqa: S603 - fixed argv, no untrusted input
        [sys.executable, "-c", code], capture_output=True, text=True, check=False, env=env
    )
    assert result.returncode == 0, result.stderr


def test_startup_runs_warm_up_exactly_once_per_lifecycle(spy: Spy) -> None:
    app = create_app(make_settings())
    assert not passwords.dummy_verification_ready()
    with TestClient(app):
        assert passwords.dummy_verification_ready()  # ready before requests are accepted
        assert len(spy.hashes) == 1 and len(spy.verifies) == 1
        assert spy.hashes[0].startswith(PROFILE) and spy.verifies[0][0] == spy.hashes[0]
    with TestClient(app):  # another lifespan in the same process reuses the warmed state
        assert len(spy.hashes) == 1 and len(spy.verifies) == 1


def test_first_unknown_user_verification_generates_no_new_hash(spy: Spy) -> None:
    with TestClient(create_app(make_settings())):
        before = len(spy.hashes)
        passwords.dummy_verify()
        assert len(spy.hashes) == before == 1
        assert len(spy.verifies) == 2  # warm-up + the request: each a real verification
        assert spy.verifies[1][0] == spy.hashes[0]


def test_dummy_verification_performs_real_argon2_work() -> None:
    passwords.warm_up_dummy_verification()
    dummy = passwords._dummy_hash_value
    assert dummy is not None and dummy.startswith(PROFILE)
    passwords.dummy_verify()  # raises nothing on the expected mismatch


def test_concurrent_warm_up_is_safe(spy: Spy) -> None:
    start = threading.Barrier(8)
    errors: list[BaseException] = []

    def go() -> None:
        try:
            start.wait(10)
            passwords.warm_up_dummy_verification()
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=go) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert not errors
    assert len(spy.hashes) == 1 and len(spy.verifies) == 1
    assert passwords.dummy_verification_ready()


def test_cold_concurrent_dummy_verify_creates_one_hash(spy: Spy) -> None:
    start = threading.Barrier(6)

    def go() -> None:
        start.wait(10)
        passwords.dummy_verify()

    threads = [threading.Thread(target=go) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert len(spy.hashes) == 1
    assert len(spy.verifies) == 6
    assert {h for h, _ in spy.verifies} == {spy.hashes[0]}


def test_startup_failure_aborts_startup_safely_and_is_retried(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    real = passwords._HASHER
    monkeypatch.setattr(passwords, "_HASHER", Spy(real, fail_hash=True))
    app = create_app(make_settings())
    with pytest.raises(RuntimeError), TestClient(app):
        pass
    assert not passwords.dummy_verification_ready()  # control is not silently treated as active
    assert passwords._dummy_hash_value is None
    logged = capsys.readouterr().out
    assert "warm-up failed: RuntimeError" in logged
    assert "secret-detail" not in logged and "boom" not in logged
    monkeypatch.setattr(passwords, "_HASHER", real)
    with TestClient(app):  # a later start (or dummy_verify) succeeds: nothing is stuck
        assert passwords.dummy_verification_ready()


def test_warm_up_logs_no_hash_or_password(spy: Spy, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.DEBUG):
        passwords.warm_up_dummy_verification()
        passwords.dummy_verify()
    assert spy.hashes[0] not in caplog.text
    assert spy.verifies[0][1] not in caplog.text


def test_public_api_is_preserved() -> None:
    assert callable(passwords.dummy_verify)
    assert passwords.dummy_verify() is None
