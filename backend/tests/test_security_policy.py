"""Password policy (BC-T3, DECISIONS.md D-024)."""

import sys
import unicodedata

import pytest
from app.security import policy
from app.security.policy import (
    MAX_NFC_EXPANSION,
    MAX_PASSWORD_LENGTH,
    MAX_RAW_PASSWORD_LENGTH,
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


# --- F1: lone surrogates and noncharacters -----------------------------------------------------------------


@pytest.mark.parametrize(
    "bad",
    ["\ud800", "\udfff", "\udc00", "\ufdd0", "\ufdef", "\ufffe", "\uffff", "\U0001fffe", "\U0010ffff"],
)
def test_lone_surrogates_and_noncharacters_are_rejected(bad: str) -> None:
    assert validate_password("a" * 12 + bad) == [V.INVALID_CHARACTERS]
    assert validate_password(bad * 12) == [V.INVALID_CHARACTERS]


@pytest.mark.parametrize("ok", ["\ud7ff", "\ue000", "\ufdcf", "\ufdf0", "\ufffd", "\U00010000", "\U0010fffd"])
def test_neighbouring_valid_code_points_are_accepted(ok: str) -> None:
    assert validate_password("a" * 12 + ok) == []


# --- F6: raw length is bounded before normalisation --------------------------------------------------------


def test_nfc_expansion_bound_is_exact_for_this_unicode_version() -> None:
    longest = max(
        len(unicodedata.normalize("NFD", chr(c)))
        for c in range(sys.maxunicode + 1)
        if not 0xD800 <= c <= 0xDFFF
    )
    assert longest <= MAX_NFC_EXPANSION, "Unicode now has longer decompositions: raise MAX_NFC_EXPANSION"
    assert MAX_NFC_EXPANSION > 3  # a 3x bound would reject valid input (U+1F82 is 4 code points)
    assert MAX_RAW_PASSWORD_LENGTH == MAX_NFC_EXPANSION * MAX_PASSWORD_LENGTH


def test_a_four_code_point_sequence_collapses_to_one_so_three_to_one_would_be_wrong() -> None:
    four = "\u03b1\u0313\u0300\u0345"
    assert len(four) == 4 and len(unicodedata.normalize("NFC", four)) == 1
    boundary = four * MAX_PASSWORD_LENGTH  # exactly MAX_RAW_PASSWORD_LENGTH raw code points, 128 after NFC
    assert len(boundary) == MAX_RAW_PASSWORD_LENGTH
    assert validate_password(boundary) == []  # valid, and must not be rejected by the raw pre-check


def test_raw_input_over_the_bound_is_rejected_before_normalisation(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(_: str) -> str:
        raise AssertionError("normalisation must not run for oversized raw input")

    monkeypatch.setattr(policy, "normalize_password", boom)
    assert validate_password("a" * (MAX_RAW_PASSWORD_LENGTH + 1)) == [V.TOO_LONG]
    assert validate_password("a" * 10_000_000) == [V.TOO_LONG]


def test_the_raw_bound_never_rejects_an_acceptable_password() -> None:
    boundary = "\u1112\u1161\u11ab" * MAX_PASSWORD_LENGTH  # Hangul jamo: 3 raw code points become 1
    assert validate_password(boundary) == []
    assert validate_password("a" * MAX_PASSWORD_LENGTH) == []
    assert validate_password("a" * (MAX_PASSWORD_LENGTH + 1)) == [V.TOO_LONG]
