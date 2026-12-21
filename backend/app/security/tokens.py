"""Access tokens (JWT, HS256) and refresh tokens (DECISIONS.md D-006, D-024).

Access token: HS256 signed directly with SECRET_KEY, claims sub (user UUID only), iat, exp, jti, iss, aud.
The algorithm is pinned on decode (`alg=none` and every other algorithm are rejected), all claims are
required, there is zero clock leeway, and tokens over MAX_ACCESS_TOKEN_BYTES are rejected before any parsing.
exp/iat are checked here against an injectable `now` so tests are deterministic. No `typ` header is added or
required. Tokens must be pure ASCII, and the lifetime (exp - iat) may not exceed
MAX_ACCESS_TOKEN_LIFETIME (60 minutes, the same ceiling as the ACCESS_TOKEN_MINUTES setting).

Refresh token: 256 random bits (`secrets.token_urlsafe(32)`, 43 URL-safe characters); only its SHA-256 hex
digest is stored. A fast hash is appropriate because the token is high-entropy random data, not a password.

Failures raise generic errors only; no token, signature detail or key material is ever logged or put in a
message.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import jwt

ISSUER = "netsentinel"
AUDIENCE = "netsentinel-api"
ALGORITHM = "HS256"
MAX_ACCESS_TOKEN_BYTES = 2048
MIN_SECRET_KEY_BYTES = 32
MAX_ACCESS_TOKEN_LIFETIME = timedelta(minutes=60)  # matches Settings.access_token_minutes (le=60)
_MAX_LIFETIME_SECONDS = int(MAX_ACCESS_TOKEN_LIFETIME.total_seconds())
REQUIRED_CLAIMS = ("sub", "iat", "exp", "jti", "iss", "aud")

_REFRESH_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{43}")


class InvalidAccessTokenError(Exception):
    """The access token is not acceptable. The message is deliberately generic."""


class ExpiredAccessTokenError(InvalidAccessTokenError):
    """Signature and claims are valid but the token has expired (distinguishable for auditing only)."""


@dataclass(frozen=True)
class AccessTokenClaims:
    sub: uuid.UUID
    jti: str
    iat: datetime
    exp: datetime


@dataclass(frozen=True)
class IssuedAccessToken:
    token: str
    expires_in: int
    claims: AccessTokenClaims


def _now(now: datetime | None) -> datetime:
    current = now if now is not None else datetime.now(UTC)
    if current.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    return current


def _check_key(secret_key: str) -> None:
    if len(secret_key.encode("utf-8")) < MIN_SECRET_KEY_BYTES:
        raise ValueError(f"secret key must be at least {MIN_SECRET_KEY_BYTES} bytes")


def create_access_token(
    user_id: uuid.UUID, *, secret_key: str, ttl: timedelta, now: datetime | None = None
) -> IssuedAccessToken:
    _check_key(secret_key)
    if ttl <= timedelta(0):
        raise ValueError("ttl must be positive")
    issued = int(_now(now).timestamp())
    lifetime = int(ttl.total_seconds())
    if lifetime < 1:
        raise ValueError("ttl must be at least one second")
    if lifetime > _MAX_LIFETIME_SECONDS:
        raise ValueError("ttl exceeds the maximum access-token lifetime")
    jti = uuid.uuid4().hex
    payload = {
        "sub": str(user_id),
        "iat": issued,
        "exp": issued + lifetime,
        "jti": jti,
        "iss": ISSUER,
        "aud": AUDIENCE,
    }
    token = jwt.encode(payload, secret_key, algorithm=ALGORITHM)
    claims = AccessTokenClaims(
        sub=user_id,
        jti=jti,
        iat=datetime.fromtimestamp(issued, UTC),
        exp=datetime.fromtimestamp(issued + lifetime, UTC),
    )
    return IssuedAccessToken(token=token, expires_in=lifetime, claims=claims)


def decode_access_token(token: str, *, secret_key: str, now: datetime | None = None) -> AccessTokenClaims:
    _check_key(secret_key)
    current = int(_now(now).timestamp())
    # Checked before PyJWT is called: a compact JWT is pure ASCII, so non-ASCII input (including lone
    # surrogates, which make PyJWT raise UnicodeEncodeError) is invalid; for ASCII, characters == bytes.
    if not isinstance(token, str) or len(token) > MAX_ACCESS_TOKEN_BYTES or not token.isascii():
        raise InvalidAccessTokenError("invalid access token")
    try:
        payload = jwt.decode(
            token,
            secret_key,
            algorithms=[ALGORITHM],  # pinned: rejects alg=none and algorithm confusion
            audience=AUDIENCE,
            issuer=ISSUER,
            leeway=0,
            options={"require": list(REQUIRED_CLAIMS), "verify_exp": False, "verify_iat": False},
        )
    except jwt.PyJWTError:
        raise InvalidAccessTokenError("invalid access token") from None

    if payload.get("aud") != AUDIENCE:  # PyJWT also accepts a list containing it; we only ever mint a string
        raise InvalidAccessTokenError("invalid access token")
    iat, exp, jti, sub = payload.get("iat"), payload.get("exp"), payload.get("jti"), payload.get("sub")
    if not (isinstance(iat, int) and not isinstance(iat, bool)):
        raise InvalidAccessTokenError("invalid access token")
    if not (isinstance(exp, int) and not isinstance(exp, bool)) or not isinstance(jti, str):
        raise InvalidAccessTokenError("invalid access token")
    # Invalid: iat in the future (zero leeway), a negative timestamp, a non-positive or over-long lifetime.
    # These bounds also keep every later datetime conversion inside the representable range.
    if iat > current or iat < 0 or exp <= iat or exp - iat > _MAX_LIFETIME_SECONDS:
        raise InvalidAccessTokenError("invalid access token")
    try:
        user_id = uuid.UUID(sub) if isinstance(sub, str) else None
    except ValueError:
        user_id = None
    if user_id is None:
        raise InvalidAccessTokenError("invalid access token")
    if exp <= current:
        raise ExpiredAccessTokenError("invalid access token")
    try:
        issued_at, expires_at = datetime.fromtimestamp(iat, UTC), datetime.fromtimestamp(exp, UTC)
    except (OverflowError, OSError, ValueError):  # unreachable after the bounds above; defence in depth
        raise InvalidAccessTokenError("invalid access token") from None
    return AccessTokenClaims(sub=user_id, jti=jti, iat=issued_at, exp=expires_at)


@dataclass(frozen=True)
class IssuedRefreshToken:
    raw: str
    token_hash: str


def looks_like_refresh_token(raw: str) -> bool:
    """Cheap shape check so malformed client input is rejected before hashing or any database lookup."""
    return isinstance(raw, str) and _REFRESH_TOKEN_RE.fullmatch(raw) is not None


def hash_refresh_token(raw: str) -> str:
    if not looks_like_refresh_token(raw):
        raise ValueError("malformed refresh token")
    return hashlib.sha256(raw.encode("ascii")).hexdigest()


def new_refresh_token() -> IssuedRefreshToken:
    raw = secrets.token_urlsafe(32)
    return IssuedRefreshToken(raw=raw, token_hash=hash_refresh_token(raw))


def refresh_token_matches(raw: str, stored_hash: str) -> bool:
    """Constant-time comparison of a presented token against a stored digest (False for malformed input)."""
    if not looks_like_refresh_token(raw):
        return False
    return hmac.compare_digest(
        hashlib.sha256(raw.encode("ascii")).hexdigest().encode(), stored_hash.encode("utf-8", "replace")
    )
