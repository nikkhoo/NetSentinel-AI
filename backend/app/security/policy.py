"""Password policy (DECISIONS.md D-024).

The 12-character minimum is a *project requirement* of NetSentinel AI (configuration cannot lower it;
`PASSWORD_MIN_LENGTH` may only raise it). No compliance with NIST SP 800-63B-4 is claimed for these
single-factor passwords.

Rules, applied to the NFC-normalised password (see `passwords.normalize_password`), lengths in code points:
- at least MIN_PASSWORD_LENGTH (12) and at most MAX_PASSWORD_LENGTH (128) characters;
- not whitespace-only;
- no control characters (Unicode category Cc, which includes NUL, tab and newline);
- must not contain the username or the e-mail local part, case-insensitively and Unicode-normalised
  (NFKC + casefold), but only when that part has at least MIN_COMPARED_PART_LENGTH (4) characters, so very
  short usernames do not reject almost every password.
"""

from __future__ import annotations

import unicodedata
from collections.abc import Iterable
from enum import StrEnum

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128
MIN_COMPARED_PART_LENGTH = 4


class PasswordViolation(StrEnum):
    TOO_SHORT = "too_short"
    TOO_LONG = "too_long"
    WHITESPACE_ONLY = "whitespace_only"
    CONTROL_CHARACTERS = "control_characters"
    CONTAINS_USERNAME = "contains_username"
    CONTAINS_EMAIL_LOCAL_PART = "contains_email_local_part"


def normalize_password(password: str) -> str:
    """NFC normalisation, applied identically before hashing, verification and policy checks."""
    return unicodedata.normalize("NFC", password)


def has_control_characters(password: str) -> bool:
    return any(unicodedata.category(ch) == "Cc" for ch in password)


def _fold(value: str) -> str:
    return unicodedata.normalize("NFKC", value).casefold()


def email_local_part(email: str) -> str:
    """The part before the last '@' (the whole string if there is none)."""
    return email.rsplit("@", 1)[0] if "@" in email else email


def validate_password(
    password: str, *, username: str = "", email: str = "", min_length: int = MIN_PASSWORD_LENGTH
) -> list[PasswordViolation]:
    """Return every violated rule (empty list = acceptable). Never echoes the password."""
    if min_length < MIN_PASSWORD_LENGTH:
        raise ValueError(f"min_length must be at least {MIN_PASSWORD_LENGTH}")
    normalized = normalize_password(password)
    violations: list[PasswordViolation] = []
    if len(normalized) < min_length:
        violations.append(PasswordViolation.TOO_SHORT)
    if len(normalized) > MAX_PASSWORD_LENGTH:
        violations.append(PasswordViolation.TOO_LONG)
    if not normalized.strip():
        violations.append(PasswordViolation.WHITESPACE_ONLY)
    if has_control_characters(normalized):
        violations.append(PasswordViolation.CONTROL_CHARACTERS)

    folded = _fold(normalized)
    for part, violation in _compared_parts(username, email):
        if part in folded:
            violations.append(violation)
    return violations


def _compared_parts(username: str, email: str) -> Iterable[tuple[str, PasswordViolation]]:
    candidates = (
        (_fold(username), PasswordViolation.CONTAINS_USERNAME),
        (_fold(email_local_part(email)), PasswordViolation.CONTAINS_EMAIL_LOCAL_PART),
    )
    for part, violation in candidates:
        if len(part) >= MIN_COMPARED_PART_LENGTH:
            yield part, violation
