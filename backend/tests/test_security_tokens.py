"""Access and refresh tokens (BC-T3)."""

import base64
import hashlib
import json
import logging
import uuid
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from app.security.tokens import (
    AUDIENCE,
    ISSUER,
    MAX_ACCESS_TOKEN_BYTES,
    MAX_ACCESS_TOKEN_LIFETIME,
    ExpiredAccessTokenError,
    InvalidAccessTokenError,
    create_access_token,
    decode_access_token,
    hash_refresh_token,
    looks_like_refresh_token,
    new_refresh_token,
    refresh_token_matches,
)

KEY = "k" * 32
OTHER_KEY = "o" * 32
NOW = datetime(2026, 12, 21, 12, 0, 0, tzinfo=UTC)
UID = uuid.UUID("12345678-1234-5678-1234-567812345678")
TTL = timedelta(minutes=15)


def _claims(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "sub": str(UID),
        "iat": int(NOW.timestamp()),
        "exp": int(NOW.timestamp()) + 900,
        "jti": "abc123",
        "iss": ISSUER,
        "aud": AUDIENCE,
    }
    base.update(overrides)
    return {k: v for k, v in base.items() if v is not None}


def _token(key: str = KEY, algorithm: str = "HS256", **overrides: object) -> str:
    return jwt.encode(_claims(**overrides), key, algorithm=algorithm)


def _b64(data: dict[str, object]) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


def decode(token: str, now: datetime = NOW, key: str = KEY) -> object:
    return decode_access_token(token, secret_key=key, now=now)


# --- creation and the happy path ---------------------------------------------------------------------------


def test_create_and_decode_round_trip() -> None:
    issued = create_access_token(UID, secret_key=KEY, ttl=TTL, now=NOW)
    assert issued.expires_in == 900
    claims = decode_access_token(issued.token, secret_key=KEY, now=NOW)
    assert claims.sub == UID and claims.jti == issued.claims.jti
    assert claims.iat == NOW and claims.exp == NOW + TTL


def test_token_contents_are_minimal_and_use_the_specified_claims() -> None:
    issued = create_access_token(UID, secret_key=KEY, ttl=TTL, now=NOW)
    header = jwt.get_unverified_header(issued.token)
    payload = jwt.decode(issued.token, options={"verify_signature": False})
    assert header == {"alg": "HS256", "typ": "JWT"}  # no custom typ is added (decision 6)
    assert set(payload) == {"sub", "iat", "exp", "jti", "iss", "aud"}  # no role, username or e-mail
    assert payload["iss"] == "netsentinel" and payload["aud"] == "netsentinel-api"
    assert payload["sub"] == str(UID)


def test_jti_is_unique_per_token() -> None:
    jtis = {create_access_token(UID, secret_key=KEY, ttl=TTL, now=NOW).claims.jti for _ in range(200)}
    assert len(jtis) == 200


def test_default_clock_is_utc_now() -> None:
    issued = create_access_token(UID, secret_key=KEY, ttl=TTL)
    assert abs((issued.claims.iat - datetime.now(UTC)).total_seconds()) < 5
    decode_access_token(issued.token, secret_key=KEY)


@pytest.mark.parametrize("ttl", [timedelta(0), timedelta(seconds=-5), timedelta(milliseconds=500)])
def test_invalid_ttl_is_rejected(ttl: timedelta) -> None:
    with pytest.raises(ValueError):
        create_access_token(UID, secret_key=KEY, ttl=ttl, now=NOW)


def test_short_secret_and_naive_clock_are_rejected() -> None:
    with pytest.raises(ValueError):
        create_access_token(UID, secret_key="short", ttl=TTL, now=NOW)
    with pytest.raises(ValueError):
        decode_access_token("x", secret_key="short", now=NOW)
    with pytest.raises(ValueError):
        create_access_token(UID, secret_key=KEY, ttl=TTL, now=datetime(2026, 1, 1))


# --- expiry, zero leeway -----------------------------------------------------------------------------------


def test_expiry_boundaries_have_zero_leeway() -> None:
    token = _token()
    decode(token, NOW + timedelta(seconds=899))  # one second before exp: ok
    with pytest.raises(ExpiredAccessTokenError):
        decode(token, NOW + timedelta(seconds=900))  # exactly exp: expired
    with pytest.raises(ExpiredAccessTokenError):
        decode(token, NOW + timedelta(hours=1))


def test_token_issued_in_the_future_is_rejected_without_leeway() -> None:
    token = _token()
    decode(token, NOW)  # iat == now is fine
    with pytest.raises(InvalidAccessTokenError) as exc:
        decode(token, NOW - timedelta(seconds=1))  # iat one second in the future
    assert not isinstance(exc.value, ExpiredAccessTokenError)


def test_non_positive_lifetime_is_rejected() -> None:
    with pytest.raises(InvalidAccessTokenError):
        decode(_token(exp=int(NOW.timestamp())))
    with pytest.raises(InvalidAccessTokenError):
        decode(_token(exp=int(NOW.timestamp()) - 10))


# --- signature, algorithm, claims --------------------------------------------------------------------------


def test_wrong_key_and_tampered_tokens_are_rejected() -> None:
    with pytest.raises(InvalidAccessTokenError):
        decode(_token(key=OTHER_KEY))
    good = _token()
    head, payload, sig = good.split(".")
    forged_payload = _b64({**_claims(), "sub": str(uuid.uuid4())})
    for tampered in (
        f"{head}.{forged_payload}.{sig}",
        f"{head}.{payload}.{sig[:-2]}AA",
        f"{head}.{payload}.",
    ):
        with pytest.raises(InvalidAccessTokenError):
            decode(tampered)


def test_alg_none_is_rejected() -> None:
    unsigned = f"{_b64({'alg': 'none', 'typ': 'JWT'})}.{_b64(_claims())}."
    with pytest.raises(InvalidAccessTokenError):
        decode(unsigned)
    with pytest.raises(InvalidAccessTokenError):
        decode(unsigned + "x")
    with pytest.raises(InvalidAccessTokenError):
        decode(f"{_b64({'alg': 'None', 'typ': 'JWT'})}.{_b64(_claims())}.")


@pytest.mark.filterwarnings("ignore:The HMAC key is:UserWarning")  # forging with the 32-byte key is the point
@pytest.mark.parametrize("algorithm", ["HS384", "HS512"])
def test_other_hmac_algorithms_are_rejected(algorithm: str) -> None:
    with pytest.raises(InvalidAccessTokenError):
        decode(_token(algorithm=algorithm))


def test_algorithm_confusion_with_an_asymmetric_header_is_rejected() -> None:
    forged = f"{_b64({'alg': 'RS256', 'typ': 'JWT'})}.{_b64(_claims())}.{_b64({'x': 1})}"
    with pytest.raises(InvalidAccessTokenError):
        decode(forged)


@pytest.mark.parametrize("claim", ["sub", "iat", "exp", "jti", "iss", "aud"])
def test_every_required_claim_must_be_present(claim: str) -> None:
    token = jwt.encode({k: v for k, v in _claims().items() if k != claim}, KEY, algorithm="HS256")
    with pytest.raises(InvalidAccessTokenError):
        decode(token)


@pytest.mark.parametrize(
    "overrides",
    [
        {"aud": "someone-else"},
        {"aud": ["netsentinel-api", "other"]},
        {"iss": "attacker"},
        {"iss": "NetSentinel"},
        {"sub": "not-a-uuid"},
        {"sub": 12345},
        {"sub": ""},
        {"jti": 7},
        {"iat": "now"},
        {"exp": "later"},
        {"iat": True},
        {"exp": 1.5e12},
    ],
)
def test_wrong_or_mistyped_claims_are_rejected(overrides: dict[str, object]) -> None:
    with pytest.raises(InvalidAccessTokenError):
        decode(_token(**overrides))


def test_extra_claims_such_as_a_forged_role_are_ignored_not_trusted() -> None:
    claims = decode_access_token(_token(role="admin", is_admin=True), secret_key=KEY, now=NOW)
    assert not hasattr(claims, "role") and claims.sub == UID


@pytest.mark.parametrize(
    "junk", ["", "a", "a.b", "a.b.c", "....", "\x00", "\u00e9.\u00e9.\u00e9", "Bearer " + "x" * 50]
)
def test_garbage_is_rejected_with_the_generic_error(junk: str) -> None:
    with pytest.raises(InvalidAccessTokenError) as exc:
        decode(junk)
    assert str(exc.value) == "invalid access token" and exc.value.__cause__ is None


# --- F2: non-ASCII tokens ----------------------------------------------------------------------------------


@pytest.mark.parametrize("junk", ["\ud800abc", "\u00e9.\u00e9.\u00e9", _token() + "\u00e9", "\U0001f600"])
def test_non_ascii_tokens_are_rejected_before_pyjwt_is_called(
    monkeypatch: pytest.MonkeyPatch, junk: str
) -> None:
    def boom(*_: object, **__: object) -> object:
        raise AssertionError("jwt.decode must not be reached for non-ASCII input")

    monkeypatch.setattr(jwt, "decode", boom)
    with pytest.raises(InvalidAccessTokenError) as exc:
        decode(junk)
    assert str(exc.value) == "invalid access token" and exc.value.__cause__ is None


def test_a_lone_surrogate_never_leaks_unicode_encode_error() -> None:
    with pytest.raises(InvalidAccessTokenError):
        decode("\ud800abc")  # without the guard PyJWT raises UnicodeEncodeError


# --- F4: extreme timestamps and lifetime -------------------------------------------------------------------

BASE = int(NOW.timestamp())


@pytest.mark.parametrize(
    "overrides",
    [
        {"exp": 10**18},
        {"exp": 2**62},
        {"exp": 2**40},
        {"exp": 10**400},
        {"iat": -(10**18), "exp": -(10**18) + 5},
        {"iat": -1, "exp": 5},
        {"iat": 10**18, "exp": 10**18 + 5},
        {"iat": 0, "exp": 2**63},
    ],
)
def test_extreme_timestamps_raise_only_the_generic_error(overrides: dict[str, object]) -> None:
    with pytest.raises(InvalidAccessTokenError) as exc:
        decode(_token(**overrides))
    assert str(exc.value) in {"invalid access token"}


def test_maximum_lifetime_is_sixty_minutes_matching_the_setting() -> None:
    from app.core.config import Settings

    assert timedelta(minutes=60) == MAX_ACCESS_TOKEN_LIFETIME
    ceiling = Settings.model_fields["access_token_minutes"].metadata
    assert any(getattr(m, "le", None) == 60 for m in ceiling)


def test_lifetime_boundary_on_create_and_decode() -> None:
    issued = create_access_token(UID, secret_key=KEY, ttl=MAX_ACCESS_TOKEN_LIFETIME, now=NOW)
    assert issued.expires_in == 3600
    decode(issued.token)
    with pytest.raises(ValueError):
        create_access_token(
            UID, secret_key=KEY, ttl=MAX_ACCESS_TOKEN_LIFETIME + timedelta(seconds=1), now=NOW
        )
    decode(_token(exp=BASE + 3600))
    with pytest.raises(InvalidAccessTokenError) as exc:
        decode(_token(exp=BASE + 3601))
    assert not isinstance(exc.value, ExpiredAccessTokenError)
    with pytest.raises(InvalidAccessTokenError):
        decode(_token(exp=BASE + 86_400))  # 24 hours: valid signature, but over the project limit


def test_a_signed_over_long_token_is_rejected_even_when_unexpired() -> None:
    with pytest.raises(InvalidAccessTokenError):
        decode(_token(iat=BASE - 10, exp=BASE + 7 * 86_400))


# --- size guard --------------------------------------------------------------------------------------------


def test_tokens_over_2_kib_are_rejected_before_decoding(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_: object, **__: object) -> object:
        raise AssertionError("jwt.decode must not be reached for oversized tokens")

    monkeypatch.setattr(jwt, "decode", boom)
    assert MAX_ACCESS_TOKEN_BYTES == 2048
    with pytest.raises(InvalidAccessTokenError):
        decode("a" * 2049)
    with pytest.raises(InvalidAccessTokenError):
        decode("\u00e9" * 1025)  # 2050 bytes in UTF-8


def test_a_token_at_the_limit_is_still_parsed() -> None:
    padded = _token(pad="p" * 1000)  # a legitimate but large token well under 2 KiB
    assert len(padded) < MAX_ACCESS_TOKEN_BYTES
    decode(padded)
    too_big = _token(pad="p" * 1800)
    assert len(too_big) > MAX_ACCESS_TOKEN_BYTES
    with pytest.raises(InvalidAccessTokenError):
        decode(too_big)


def test_errors_carry_no_token_or_key_material(caplog: pytest.LogCaptureFixture) -> None:
    token = _token(key=OTHER_KEY)
    with caplog.at_level(logging.DEBUG), pytest.raises(InvalidAccessTokenError) as exc:
        decode(token)
    assert token not in str(exc.value) and KEY not in str(exc.value) and OTHER_KEY not in str(exc.value)
    assert token not in caplog.text and KEY not in caplog.text


# --- refresh tokens ----------------------------------------------------------------------------------------


def test_refresh_token_shape_and_uniqueness() -> None:
    tokens = [new_refresh_token() for _ in range(1000)]
    assert len({t.raw for t in tokens}) == 1000
    assert len({t.token_hash for t in tokens}) == 1000
    t = tokens[0]
    assert len(t.raw) == 43 and looks_like_refresh_token(t.raw)  # 256 bits of url-safe base64
    assert len(t.token_hash) == 64 and int(t.token_hash, 16) >= 0
    assert t.raw not in t.token_hash


def test_refresh_token_hash_is_stable_sha256() -> None:
    raw = "A" * 43
    assert hash_refresh_token(raw) == hash_refresh_token(raw)
    assert hash_refresh_token(raw) == hashlib.sha256(raw.encode()).hexdigest()
    assert hash_refresh_token("A" * 43) != hash_refresh_token("B" * 43)


@pytest.mark.parametrize(
    "bad", ["", "short", "A" * 42, "A" * 44, "A" * 42 + "!", "A" * 42 + " ", "A" * 42 + "\n", "\u00e9" * 43]
)
def test_malformed_refresh_tokens_are_rejected(bad: str) -> None:
    assert looks_like_refresh_token(bad) is False
    with pytest.raises(ValueError):
        hash_refresh_token(bad)
    assert refresh_token_matches(bad, "0" * 64) is False


def test_refresh_token_matching_is_exact() -> None:
    t = new_refresh_token()
    assert refresh_token_matches(t.raw, t.token_hash) is True
    assert refresh_token_matches(new_refresh_token().raw, t.token_hash) is False
    assert refresh_token_matches(t.raw, t.token_hash.upper()) is False
    assert refresh_token_matches(t.raw, "") is False


def test_refresh_matching_uses_a_constant_time_comparison(monkeypatch: pytest.MonkeyPatch) -> None:
    import hmac as hmac_module

    calls: list[int] = []
    real = hmac_module.compare_digest

    def spy(a: bytes, b: bytes) -> bool:
        calls.append(1)
        return real(a, b)

    monkeypatch.setattr("app.security.tokens.hmac.compare_digest", spy)
    t = new_refresh_token()
    assert refresh_token_matches(t.raw, t.token_hash) is True
    assert calls == [1]


def test_no_secret_material_in_logs_across_the_whole_flow(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.DEBUG):
        issued = create_access_token(UID, secret_key=KEY, ttl=TTL, now=NOW)
        decode_access_token(issued.token, secret_key=KEY, now=NOW)
        refresh = new_refresh_token()
        refresh_token_matches(refresh.raw, refresh.token_hash)
    for secret in (issued.token, KEY, refresh.raw, refresh.token_hash):
        assert secret not in caplog.text
