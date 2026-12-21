"""Password policy (BC-T3, DECISIONS.md D-024)."""

import pytest
from app.security.policy import (
    MAX_PASSWORD_LENGTH,
    MIN_PASSWORD_LENGTH,
    PasswordViolation,
    email_local_part,
    validate_password,
)

V = PasswordViolation
GOOD = "correct horse battery staple"


def test_limits_are_the_project_requirements() -> None:
    assert (MIN_PASSWORD_LENGTH, MAX_PASSWORD_LENGTH) == (12, 128)


@pytest.mark.parametrize(
    ("password", "expected"),
    [
        (GOOD, []),
        ("a" * 12, []),
        ("a" * 11, [V.TOO_SHORT]),
        ("a" * 128, []),
        ("a" * 129, [V.TOO_LONG]),
        ("", [V.TOO_SHORT, V.WHITESPACE_ONLY]),
        (" " * 20, [V.WHITESPACE_ONLY]),
        ("pass phrase with spaces ok", []),
        ("p\u00e4ssw\u00f6rd-\u00fcber-l\u00e4ng", []),
        ("\U0001f512" * 12, []),  # emoji count as one code point each
        ("\U0001f512" * 11, [V.TOO_SHORT]),
        ("x" * 11 + "\x00", [V.CONTROL_CHARACTERS]),
        ("tab\tin-the-middle-of-it", [V.CONTROL_CHARACTERS]),
        ("line\nbreak-in-the-password", [V.CONTROL_CHARACTERS]),
        ("bell\x07-in-the-password!", [V.CONTROL_CHARACTERS]),
        ("del\x7f-in-the-password!!!", [V.CONTROL_CHARACTERS]),
    ],
)
def test_length_whitespace_and_control_characters(password: str, expected: list[V]) -> None:
    assert validate_password(password) == expected


def test_length_is_counted_in_code_points_after_nfc() -> None:
    decomposed = "e\u0301" * 6  # 12 code points, 6 after NFC
    assert validate_password(decomposed) == [V.TOO_SHORT]
    composed_12 = "\u00e9" * 12
    assert validate_password(composed_12) == []


def test_configured_minimum_can_raise_but_never_lower_the_requirement() -> None:
    assert validate_password("a" * 14, min_length=16) == [V.TOO_SHORT]
    assert validate_password("a" * 16, min_length=16) == []
    with pytest.raises(ValueError):
        validate_password(GOOD, min_length=8)


@pytest.mark.parametrize(
    ("password", "username", "email", "expected"),
    [
        ("xx-Administrator-xx", "administrator", "", [V.CONTAINS_USERNAME]),
        ("ADMINISTRATOR1234", "Administrator", "", [V.CONTAINS_USERNAME]),
        ("administrator", "administrator", "", [V.TOO_SHORT, V.CONTAINS_USERNAME][1:]),
        ("my-jane.doe-secret!", "someone", "jane.doe@example.com", [V.CONTAINS_EMAIL_LOCAL_PART]),
        ("JANE.DOE-in-caps-1234", "someone", "Jane.Doe@Example.com", [V.CONTAINS_EMAIL_LOCAL_PART]),
        ("the-quick-brown-fox!", "someone", "jane.doe@example.com", []),
        (
            "example.com-is-the-domain",
            "someone",
            "jane.doe@example.com",
            [],
        ),  # only the local part is compared
        (
            "jane.doe-plus-admin1",
            "admin1",
            "jane.doe@example.com",
            [V.CONTAINS_USERNAME, V.CONTAINS_EMAIL_LOCAL_PART],
        ),
    ],
)
def test_username_and_email_containment(password: str, username: str, email: str, expected: list[V]) -> None:
    result = validate_password(password, username=username, email=email)
    assert [v for v in result if v not in {V.TOO_SHORT}] == expected


@pytest.mark.parametrize("short_part", ["abc", "bob", "al", "x", ""])
def test_parts_shorter_than_four_characters_are_not_compared(short_part: str) -> None:
    password = f"zz-{short_part}-contains-it-zz"
    assert validate_password(password, username=short_part, email=f"{short_part}@example.com") == []


def test_four_character_part_is_compared() -> None:
    assert validate_password("zz-bob1-contains-it-zz", username="bob1") == [V.CONTAINS_USERNAME]


def test_containment_uses_unicode_normalisation_and_casefold() -> None:
    # fullwidth letters and the sharp s fold to their plain forms under NFKC + casefold
    assert validate_password("zz-\uff55\uff53\uff45\uff52\uff4e-zz-zz", username="usern") == [
        V.CONTAINS_USERNAME
    ]
    assert validate_password("zz-STRASSE-zz-zzz", username="stra\u00dfe") == [V.CONTAINS_USERNAME]
    assert validate_password("zz-cafe\u0301-zz-zzz", username="caf\u00e9") == [V.CONTAINS_USERNAME]


def test_email_local_part_uses_the_part_before_the_last_at() -> None:
    assert email_local_part("a.b+tag@example.com") == "a.b+tag"
    assert email_local_part('"we@ird"@example.com') == '"we@ird"'
    assert email_local_part("no-at-sign") == "no-at-sign"


def test_violations_never_echo_the_password() -> None:
    result = validate_password("secret-\x00-value", username="secret")
    assert all(isinstance(v, V) for v in result)
    assert "secret-" not in repr(result)
