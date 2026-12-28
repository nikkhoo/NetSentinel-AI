"""Argon2id password hashing (DECISIONS.md D-006, D-024).

Parameters are the named RFC 9106 low-memory profile (t=3, m=64 MiB, p=4), chosen explicitly instead of
relying on the library defaults. Passwords are NFC-normalised before hashing and before verification, and
limited to MAX_PASSWORD_LENGTH code points: oversized input is rejected, never truncated. Input longer than
MAX_RAW_PASSWORD_LENGTH raw code points is rejected before it is even normalised, and input containing lone
surrogates or noncharacters is rejected because it cannot be encoded or is not a valid password. Nothing here
logs a password or a hash.

Resource protection (F5): every real Argon2 operation (hash, verify, dummy hash, dummy verify) runs under one
process-wide permit (``app.security.capacity``). When capacity is exhausted ``Argon2CapacityError`` propagates
(HTTP: 503 + Retry-After via ``app.core.errors``). Early rejections (oversize input, invalid characters,
non-Argon2 prefix) cost no Argon2 work and take no permit. The ``*_async`` wrappers run the blocking work in
the worker-thread pool so the event loop is never blocked while waiting for a permit.

Dummy verification (F3): the dummy hash is generated and one real verification is spent during application
startup (``warm_up_dummy_verification``), never at import time, so the first unknown-user request pays no
hash-generation penalty. ``dummy_verify`` stays safe if warm-up did not run (it generates lazily under a
lock) so the control is never silently skipped.
"""

from __future__ import annotations

import contextlib
import logging
import secrets
import threading

from argon2 import PasswordHasher, Type, extract_parameters, profiles
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi.concurrency import run_in_threadpool

from app.security.capacity import argon2_permit
from app.security.policy import (
    MAX_PASSWORD_LENGTH,
    exceeds_raw_length,
    has_invalid_characters,
    normalize_password,
)

logger = logging.getLogger(__name__)

_HASHER = PasswordHasher.from_parameters(profiles.RFC_9106_LOW_MEMORY)
_PREFIX = "$argon2id$"

# Stored-hash cost policy. An encoded Argon2 hash carries its own m/t/p and argon2-cffi verifies with the
# *embedded* costs, so a corrupted or planted hash could make one verification arbitrarily expensive (the
# limiter bounds how many run at once, not how costly each is). Ceilings are the application's own profile:
# hashes with costs at or below it (legitimate legacy or weaker hashes, flagged by ``needs_rehash``) still
# verify; anything above is refused before any Argon2 work. Changing the hashing profile means raising these.
_MAX_MEMORY_KIB = profiles.RFC_9106_LOW_MEMORY.memory_cost
_MAX_TIME_COST = profiles.RFC_9106_LOW_MEMORY.time_cost
_MAX_PARALLELISM = profiles.RFC_9106_LOW_MEMORY.parallelism
_ARGON2_VERSION = 0x13  # 19; only the current version is produced or accepted
_MIN_SALT_BYTES, _MAX_SALT_BYTES = 8, 64
_MIN_HASH_BYTES, _MAX_HASH_BYTES = 4, 128


class PasswordTooLongError(ValueError):
    """The password exceeds MAX_PASSWORD_LENGTH code points (after NFC normalisation)."""


class InvalidPasswordCharactersError(ValueError):
    """The password contains lone surrogates or Unicode noncharacters (it cannot be hashed)."""


def hash_password(password: str) -> str:
    """Hash a password with Argon2id.

    Raises PasswordTooLongError (a ValueError) for input over the length limits and
    InvalidPasswordCharactersError (a ValueError) for lone surrogates or noncharacters. Neither message
    contains any part of the password.
    """
    if exceeds_raw_length(password):
        raise PasswordTooLongError(f"password exceeds {MAX_PASSWORD_LENGTH} characters")
    normalized = normalize_password(password)
    if len(normalized) > MAX_PASSWORD_LENGTH:
        raise PasswordTooLongError(f"password exceeds {MAX_PASSWORD_LENGTH} characters")
    if has_invalid_characters(normalized):
        raise InvalidPasswordCharactersError("password contains invalid characters")
    try:
        with argon2_permit():
            return _HASHER.hash(normalized)
    except UnicodeEncodeError:  # defence in depth; has_invalid_characters already covers surrogates
        raise InvalidPasswordCharactersError("password contains invalid characters") from None


def _acceptable_stored_hash(stored_hash: str) -> bool:
    """Parse the encoded hash (argon2-cffi's parser, no Argon2 work) and check it against the policy."""
    try:
        params = extract_parameters(stored_hash)
    except (InvalidHashError, ValueError):
        return False
    return (
        params.type is Type.ID
        and params.version == _ARGON2_VERSION
        and 1 <= params.parallelism <= _MAX_PARALLELISM
        and 1 <= params.time_cost <= _MAX_TIME_COST
        and 8 * params.parallelism <= params.memory_cost <= _MAX_MEMORY_KIB
        and _MIN_SALT_BYTES <= params.salt_len <= _MAX_SALT_BYTES
        and _MIN_HASH_BYTES <= params.hash_len <= _MAX_HASH_BYTES
    )


def verify_password(stored_hash: str, password: str) -> bool:
    """True only for a matching Argon2id hash; oversized or invalid input and bad hashes give False."""
    if exceeds_raw_length(password):  # rejected before normalisation
        return False
    normalized = normalize_password(password)
    if len(normalized) > MAX_PASSWORD_LENGTH or has_invalid_characters(normalized):
        return False
    if not stored_hash.startswith(_PREFIX):
        logger.warning("stored password hash is not Argon2id; verification refused")
        return False
    if not _acceptable_stored_hash(
        stored_hash
    ):  # before any permit or Argon2 work; nothing about it is logged
        logger.warning("stored password hash rejected (malformed, or costs outside the accepted policy)")
        return False
    try:
        with argon2_permit():
            return _HASHER.verify(stored_hash, normalized)
    except VerifyMismatchError:
        return False
    except UnicodeEncodeError:  # defence in depth
        return False
    except (VerificationError, InvalidHashError):
        logger.warning("stored password hash could not be verified (malformed or unsupported)")
        return False


def needs_rehash(stored_hash: str) -> bool:
    """True when the hash does not use the current parameters (or is not a valid Argon2id hash)."""
    if not stored_hash.startswith(_PREFIX):
        return True
    try:
        return _HASHER.check_needs_rehash(stored_hash)
    except InvalidHashError:
        return True


_dummy_lock = threading.Lock()
_dummy_hash_value: str | None = None
_dummy_warmed = False


def _ensure_dummy_hash() -> str:
    """The cached dummy hash; generated once (under a lock and a permit) if absent."""
    global _dummy_hash_value
    value = _dummy_hash_value
    if value is not None:
        return value
    with _dummy_lock:
        if _dummy_hash_value is None:
            with argon2_permit():
                _dummy_hash_value = _HASHER.hash(secrets.token_urlsafe(24))
        return _dummy_hash_value


def _spend_dummy_verification(dummy: str) -> None:
    with argon2_permit(), contextlib.suppress(VerifyMismatchError):
        _HASHER.verify(dummy, secrets.token_urlsafe(16))


def warm_up_dummy_verification() -> None:
    """Generate and cache the dummy hash and spend one real verification (idempotent, thread-safe).

    Called from the application lifespan before requests are accepted. Concurrent callers are serialised, so
    exactly one hash and one verification happen per process until ``reset_dummy_verification``. Any failure
    propagates and leaves the state not warmed (a later call retries).
    """
    global _dummy_warmed
    if _dummy_warmed:
        return
    dummy = _ensure_dummy_hash()
    with _dummy_lock:
        if _dummy_warmed:
            return
        _spend_dummy_verification(dummy)
        _dummy_warmed = True


def dummy_verification_ready() -> bool:
    return _dummy_warmed


def reset_dummy_verification() -> None:
    """Forget the dummy hash and warm-up state (test hook)."""
    global _dummy_hash_value, _dummy_warmed
    with _dummy_lock:
        _dummy_hash_value = None
        _dummy_warmed = False


def dummy_verify() -> None:
    """Spend one full Argon2id verification (same parameters): unknown-user timing equalisation."""
    _spend_dummy_verification(_ensure_dummy_hash())


async def hash_password_async(password: str) -> str:
    return await run_in_threadpool(hash_password, password)


async def verify_password_async(stored_hash: str, password: str) -> bool:
    return await run_in_threadpool(verify_password, stored_hash, password)


async def dummy_verify_async() -> None:
    await run_in_threadpool(dummy_verify)
