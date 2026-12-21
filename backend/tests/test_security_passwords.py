"""Argon2id hashing (BC-T3)."""

import logging

import pytest
from app.security import passwords
from app.security.passwords import (
    PasswordTooLongError,
    dummy_verify,
    hash_password,
    needs_rehash,
    verify_password,
)
from argon2 import PasswordHasher, profiles

PW = "correct horse battery staple"


@pytest.fixture(scope="module")
def stored() -> str:
    return hash_password(PW)


def test_hash_is_argon2id_with_the_rfc9106_low_memory_profile(stored: str) -> None:
    assert stored.startswith("$argon2id$v=19$m=65536,t=3,p=4$")
    p = profiles.RFC_9106_LOW_MEMORY
    assert (p.time_cost, p.memory_cost, p.parallelism) == (3, 65536, 4)
    assert PW not in stored


def test_round_trip_and_wrong_password(stored: str) -> None:
    assert verify_password(stored, PW) is True
    assert verify_password(stored, PW + "x") is False
    assert verify_password(stored, "") is False
    assert verify_password(stored, PW.upper()) is False


def test_hashes_are_salted(stored: str) -> None:
    assert hash_password(PW) != stored


def test_nfc_normalisation_is_applied_consistently() -> None:
    composed, decomposed = "caf\u00e9-au-lait-12", "cafe\u0301-au-lait-12"
    h = hash_password(composed)
    assert verify_password(h, decomposed) is True  # same password after NFC
    assert verify_password(hash_password(decomposed), composed) is True


def test_oversized_input_is_rejected_never_truncated(stored: str) -> None:
    long_pw = "a" * 128
    h = hash_password(long_pw)
    assert verify_password(h, long_pw) is True
    assert verify_password(h, long_pw + "b") is False  # 129 characters: rejected
    assert verify_password(h, "a" * 5000) is False
    # A 129th character is not silently dropped: the 128-char prefix must not verify the longer input.
    with pytest.raises(PasswordTooLongError):
        hash_password("a" * 129)


def test_oversized_check_counts_code_points_after_nfc() -> None:
    decomposed_128 = "e\u0301" * 128  # 256 code points before NFC, 128 after
    h = hash_password(decomposed_128)
    assert verify_password(h, decomposed_128) is True
    assert verify_password(h, "\u00e9" * 128) is True


def test_oversized_input_does_not_reach_argon2(monkeypatch: pytest.MonkeyPatch, stored: str) -> None:
    class Boom:
        def verify(self, *_: object, **__: object) -> bool:
            raise AssertionError("argon2 must not be called for oversized input")

    monkeypatch.setattr(passwords, "_HASHER", Boom())
    assert verify_password(stored, "a" * 129) is False


@pytest.mark.parametrize(
    "bad_hash",
    [
        "",
        "not-a-hash",
        "$argon2id$garbage",
        "$2b$12$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234",
        "$argon2i$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$aGFzaA",
    ],
)
def test_malformed_or_foreign_hashes_verify_false_and_are_logged_without_content(
    bad_hash: str, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.DEBUG):
        assert verify_password(bad_hash, PW) is False
    assert PW not in caplog.text
    if bad_hash:
        assert bad_hash not in caplog.text


def test_needs_rehash_flags_weaker_parameters(stored: str) -> None:
    assert needs_rehash(stored) is False
    weak = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1).hash(PW)
    assert weak.startswith("$argon2id$")
    assert needs_rehash(weak) is True
    assert needs_rehash("garbage") is True
    assert needs_rehash("$argon2id$garbage") is True


def test_dummy_verify_spends_one_real_argon2_verification(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, str]] = []
    real = passwords._HASHER

    class Spy:
        def hash(self, password: str) -> str:
            return real.hash(password)

        def verify(self, hash_: str, password: str) -> bool:
            calls.append((hash_, password))
            return real.verify(hash_, password)

    monkeypatch.setattr(passwords, "_HASHER", Spy())
    passwords._dummy_hash.cache_clear()
    dummy_verify()
    dummy_verify()
    assert len(calls) == 2
    assert all(h.startswith("$argon2id$v=19$m=65536,t=3,p=4$") for h, _ in calls)
    assert calls[0][0] == calls[1][0]  # one cached dummy hash, computed lazily


def test_dummy_hash_is_lazy() -> None:
    passwords._dummy_hash.cache_clear()
    assert passwords._dummy_hash.cache_info().currsize == 0
    dummy_verify()
    assert passwords._dummy_hash.cache_info().currsize == 1
