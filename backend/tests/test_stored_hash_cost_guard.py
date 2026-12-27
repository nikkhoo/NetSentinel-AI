"""Stored-hash cost guard: encoded m/t/p are validated before any Argon2 verification or permit."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Iterator

import pytest
from app.security import capacity, passwords
from app.security.passwords import hash_password, verify_password, verify_password_async
from argon2 import PasswordHasher

PW = "correct horse battery staple"
SALT_HASH = "c29tZXNhbHRzb21lc2FsdA$" + "A" * 43  # 16-byte salt, 32-byte hash (base64, no padding)


def encoded(kind: str = "argon2id", v: int = 19, m: int = 65536, t: int = 3, p: int = 4) -> str:
    return f"${kind}$v={v}$m={m},t={t},p={p}${SALT_HASH}"


class SpyHasher:
    """Counts verify calls; the real hasher is never reached for rejected hashes."""

    def __init__(self) -> None:
        self.verify_calls = 0
        self.hash_calls = 0

    def verify(self, hash_: str, password: str) -> bool:
        self.verify_calls += 1
        return True

    def hash(self, password: str) -> str:
        self.hash_calls += 1
        return "x"

    def check_needs_rehash(self, hash_: str) -> bool:
        return False


@pytest.fixture(autouse=True)
def _limiter() -> Iterator[None]:
    capacity.reset_limiter()
    yield
    capacity.reset_limiter()


@pytest.fixture(scope="module")
def stored() -> str:
    return hash_password(PW)


@pytest.fixture
def spy(monkeypatch: pytest.MonkeyPatch) -> SpyHasher:
    s = SpyHasher()
    monkeypatch.setattr(passwords, "_HASHER", s)
    return s


def test_application_generated_hash_still_verifies_and_mismatch_is_unchanged(stored: str) -> None:
    assert verify_password(stored, PW) is True
    assert verify_password(stored, PW + "x") is False


def test_weaker_legacy_costs_are_accepted(spy: SpyHasher) -> None:
    for m, t, p in [(65536, 3, 4), (32768, 2, 2), (19456, 2, 1), (8, 1, 1)]:
        assert verify_password(encoded(m=m, t=t, p=p), PW) is True  # reaches (spied) verify
    assert spy.verify_calls == 4


def test_real_weaker_hash_verifies_and_is_flagged_for_rehash() -> None:
    weak = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1).hash(PW)
    assert verify_password(weak, PW) is True
    assert passwords.needs_rehash(weak) is True


REJECTED = {
    "memory": encoded(m=65537),
    "memory-huge": encoded(m=4_000_000_000),
    "time": encoded(t=4),
    "time-huge": encoded(t=2_000_000_000),
    "parallelism": encoded(p=5),
    "parallelism-huge": encoded(p=16_000_000),
    "memory-below-8p": encoded(m=16, t=1, p=4),
    "zero-time": encoded(t=0),
    "zero-parallelism": encoded(p=0),
    "argon2i": encoded(kind="argon2i"),
    "argon2d": encoded(kind="argon2d"),
    "old-version": encoded(v=16),
    "legacy-no-version": "$argon2id$m=65536,t=3,p=4$" + SALT_HASH,
    "missing-param": f"$argon2id$v=19$m=65536,t=3${SALT_HASH}",
    "extra-param": f"$argon2id$v=19$m=65536,t=3,p=4,x=1${SALT_HASH}",
    "non-numeric": f"$argon2id$v=19$m=lots,t=3,p=4${SALT_HASH}",
    "garbage": "$argon2id$garbage",
    "empty-fields": "$argon2id$$$$$",
    "huge-salt": f"$argon2id$v=19$m=65536,t=3,p=4${'A' * 5000}${'A' * 43}",
    "huge-output": f"$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHRzb21lc2FsdA${'A' * 5000}",
    "not-argon": "$2b$12$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234",
    "": "",
}


@pytest.mark.parametrize("name", list(REJECTED))
def test_rejected_hash_never_reaches_verify_or_a_permit(name: str, spy: SpyHasher) -> None:
    capacity.configure_limiter(1, 0, 0.0)
    with capacity.get_limiter().permit():  # all capacity in use: a permit request would raise
        assert verify_password(REJECTED[name], PW) is False  # a plain False, not Argon2CapacityError
    assert spy.verify_calls == 0 and spy.hash_calls == 0


def test_rejection_logs_neither_hash_parameters_nor_password(
    spy: SpyHasher, caplog: pytest.LogCaptureFixture
) -> None:
    bad = encoded(m=4_000_000_000, t=2_000_000_000, p=16_000_000)
    with caplog.at_level(logging.DEBUG):
        assert verify_password(bad, PW) is False
    assert "4000000000" not in caplog.text and bad not in caplog.text and PW not in caplog.text
    assert "rejected" in caplog.text


def test_async_path_enforces_the_same_guard(spy: SpyHasher) -> None:
    async def run() -> list[bool]:
        return [
            await verify_password_async(encoded(m=4_000_000_000), PW),
            await verify_password_async(encoded(t=99), PW),
            await verify_password_async(encoded(p=99), PW),
            await verify_password_async("not-a-hash", PW),
        ]

    assert asyncio.run(run()) == [False, False, False, False]
    assert spy.verify_calls == 0


def test_accepted_hash_still_takes_a_permit(spy: SpyHasher) -> None:
    capacity.configure_limiter(1, 0, 0.0)
    with capacity.get_limiter().permit(), pytest.raises(capacity.Argon2CapacityError):
        verify_password(encoded(), PW)
    assert spy.verify_calls == 0
