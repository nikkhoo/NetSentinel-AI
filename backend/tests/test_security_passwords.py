"""Argon2id hashing (BC-T3)."""

import logging

import pytest
from app.security import passwords
from app.security.passwords import (
    InvalidPasswordCharactersError,
    PasswordTooLongError,
    dummy_verify,
    hash_password,
    needs_rehash,
    verify_password,
)
from app.security.policy import MAX_PASSWORD_LENGTH, MAX_RAW_PASSWORD_LENGTH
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
    passwords.reset_dummy_verification()  # F3: internal change (was functools.cache.cache_clear)
    dummy_verify()
    dummy_verify()
    assert len(calls) == 2
    assert all(h.startswith("$argon2id$v=19$m=65536,t=3,p=4$") for h, _ in calls)
    assert calls[0][0] == calls[1][0]  # one cached dummy hash, computed lazily


def test_dummy_hash_is_lazy() -> None:
    passwords.reset_dummy_verification()  # F3: internal change (was functools.cache.cache_info)
    assert passwords._dummy_hash_value is None
    dummy_verify()
    assert passwords._dummy_hash_value is not None


# --- F1: surrogates and noncharacters ----------------------------------------------------------------------

INVALID = ["\ud800" * 12, "correct horse \udfff", "\ufdd0" * 12, "pass\uffffword1234", "\U0010ffff" * 12]


@pytest.mark.parametrize("bad", INVALID)
def test_hash_password_rejects_invalid_characters_with_a_value_error(bad: str) -> None:
    with pytest.raises(InvalidPasswordCharactersError) as exc:
        hash_password(bad)
    assert isinstance(exc.value, ValueError) and not isinstance(exc.value, UnicodeEncodeError)
    assert str(exc.value) == "password contains invalid characters"  # no part of the password


@pytest.mark.parametrize("bad", INVALID)
def test_verify_password_returns_false_for_invalid_characters(stored: str, bad: str) -> None:
    assert verify_password(stored, bad) is False


def test_verify_password_survives_a_unicode_encode_error_from_the_hasher(
    monkeypatch: pytest.MonkeyPatch, stored: str
) -> None:
    class Raises:
        def verify(self, *_: object, **__: object) -> bool:
            raise UnicodeEncodeError("utf-8", "x", 0, 1, "boom")

    monkeypatch.setattr(passwords, "_HASHER", Raises())
    assert verify_password(stored, "correct horse battery") is False


def test_invalid_characters_never_reach_argon2(monkeypatch: pytest.MonkeyPatch, stored: str) -> None:
    class Boom:
        def verify(self, *_: object, **__: object) -> bool:
            raise AssertionError("argon2 must not be called")

        def hash(self, *_: object, **__: object) -> str:
            raise AssertionError("argon2 must not be called")

    monkeypatch.setattr(passwords, "_HASHER", Boom())
    assert verify_password(stored, "\ud800" * 12) is False
    with pytest.raises(InvalidPasswordCharactersError):
        hash_password("\ud800" * 12)


# --- F6: raw length is checked before normalisation --------------------------------------------------------


def test_raw_oversized_input_is_rejected_before_normalisation(
    monkeypatch: pytest.MonkeyPatch, stored: str
) -> None:
    def boom(_: str) -> str:
        raise AssertionError("normalisation must not run for oversized raw input")

    monkeypatch.setattr(passwords, "normalize_password", boom)
    too_big = "a" * (MAX_RAW_PASSWORD_LENGTH + 1)
    assert verify_password(stored, too_big) is False
    with pytest.raises(PasswordTooLongError):
        hash_password(too_big)


def test_raw_bound_accepts_the_longest_valid_decomposed_password() -> None:
    four = "\u03b1\u0313\u0300\u0345" * MAX_PASSWORD_LENGTH  # MAX_RAW_PASSWORD_LENGTH raw, 128 after NFC
    assert len(four) == MAX_RAW_PASSWORD_LENGTH
    assert verify_password(hash_password(four), four) is True
