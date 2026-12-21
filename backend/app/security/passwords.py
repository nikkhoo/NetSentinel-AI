"""Argon2id password hashing (DECISIONS.md D-006, D-024).

Parameters are the named RFC 9106 low-memory profile (t=3, m=64 MiB, p=4), chosen explicitly instead of
relying on the library defaults. Passwords are NFC-normalised before hashing and before verification, and
limited to MAX_PASSWORD_LENGTH code points: oversized input is rejected, never truncated. Nothing here logs a
password or a hash.
"""

from __future__ import annotations

import contextlib
import functools
import logging
import secrets

from argon2 import PasswordHasher, profiles
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from app.security.policy import MAX_PASSWORD_LENGTH, normalize_password

logger = logging.getLogger(__name__)

_HASHER = PasswordHasher.from_parameters(profiles.RFC_9106_LOW_MEMORY)
_PREFIX = "$argon2id$"


class PasswordTooLongError(ValueError):
    """The password exceeds MAX_PASSWORD_LENGTH code points (after NFC normalisation)."""


def hash_password(password: str) -> str:
    normalized = normalize_password(password)
    if len(normalized) > MAX_PASSWORD_LENGTH:
        raise PasswordTooLongError(f"password exceeds {MAX_PASSWORD_LENGTH} characters")
    return _HASHER.hash(normalized)


def verify_password(stored_hash: str, password: str) -> bool:
    """True only for a matching Argon2id hash; oversized input and bad hashes give False."""
    normalized = normalize_password(password)
    if len(normalized) > MAX_PASSWORD_LENGTH:
        return False
    if not stored_hash.startswith(_PREFIX):
        logger.warning("stored password hash is not Argon2id; verification refused")
        return False
    try:
        return _HASHER.verify(stored_hash, normalized)
    except VerifyMismatchError:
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


@functools.cache
def _dummy_hash() -> str:
    return _HASHER.hash(secrets.token_urlsafe(24))  # lazily, on first use (not at import time)


def dummy_verify() -> None:
    """Spend one full Argon2id verification (same parameters): unknown-user timing equalisation."""
    with contextlib.suppress(VerifyMismatchError):
        _HASHER.verify(_dummy_hash(), secrets.token_urlsafe(16))
