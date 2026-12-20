# BC-T1 change preview (historical) and implementation record

## Implementation record (updated 2026-12-20)
- **Implemented** on `review/phase3-backend-core-plan` (commit `3b8dae5`, BC-T1 as approved, and follow-up `0f2fe45`, review fixes) and **squash-merged to `main` as `b049fcf`** (PR #1, 2026-12-20).
- **Follow-up changes, which differ from the preview below:** `AUTH_RATE_LIMIT` uses full-string validation; `TRUSTED_PROXY_CIDRS` rejects host bits and networks broader than IPv4 /8 or IPv6 /16 (the preview only rejected `/0` and normalised host bits); `PASSWORD_MIN_LENGTH` and `MAX_JSON_BODY_BYTES` are passed through Compose and documented in `.env.example` (10 Compose variables instead of 8); `test_config.py` has more cases.
- **Checks that ran (sandbox, on the follow-up):** `pytest` 80 passed with PostgreSQL 16 (74 passed, 6 skipped without it); `ruff check`, `ruff format --check`, `mypy` clean; `pip-audit` no known vulnerabilities; `docker compose config -q` valid for base, dev and prod.
- **GitHub Actions (pull_request):** run 50535464390 on `3b8dae5` and run 50621900555 on `0f2fe45`, both **success**, as were run 50633456160 (`e510c4a`) and the push run 50637349397 on `main` @ `b049fcf` (frontend, backend, audit, compose-smoke; the `audit` job is advisory). The Compose smoke job built the images with the new requirements on a CI runner.
- **Still not verified:** startup with the user's real `.env`, a Docker deployment on the user's server, HTTPS, proxy CIDRs on the Ubuntu deployment (D-028).

The sections below are the preview **as it was approved**; they are kept for the record and describe the state before implementation.

**Note on wording:** the diff content below is unchanged historical material. Its test comment "plain HTTP is the only verified deployment (D-024)" (also present in `backend/tests/test_config.py`) describes the status at the time of the preview: the HTTP deployment on port 8080 is **user-reported** and was not independently verified by me. It is not independent verification of any deployment.

---

Status: **approved by the user on 2026-12-19 and since implemented and merged to `main` (`b049fcf`)** (the text below is the preview as approved; results are in `PROJECT_STATUS.md`). The proposed `cookies-and-https.md` was extended with a one-paragraph D-024 policy (no public authentication over plain HTTP).
Date: 2026-12-19 · Branch: `review/phase3-backend-core-plan` · Task: BC-T1 in
[`phase3-backend-core-plan.md`](phase3-backend-core-plan.md) · Depends on the user's approval of D-024…D-029.

## How this preview was produced and what it proves
The diffs below were generated from a **throwaway copy** of the repository (outside the repo) with the changes applied.
In that copy, before this preview was written:
- the backend tests ran: **46 passed, 6 skipped** (the 6 database tests were skipped because no database was configured for that run; skipped is not passed), including 19 new config tests;
- `ruff check`, `ruff format --check` and `mypy` (strict) were clean;
- `docker compose config` validated and showed the safe defaults (`COOKIE_SECURE: "false"`, `TRUSTED_PROXY_CIDRS: ""`, `AUTH_RATE_LIMIT: 5/minute`);
- `pip install --dry-run` resolved the four new packages (plus transitive `argon2-cffi-bindings`, `cffi`, `limits`, `deprecated`, `wrapt`, `dnspython`) and `pip-audit` reported **no known vulnerabilities** for the full runtime set.

**At preview time not yet verified:** a Docker image build with the new requirements, a GitHub Actions run, and a run against your `.env`. (The image build and CI have since run and passed; see the implementation record above. A run against the user's `.env` has not happened.)

## Files BC-T1 touches (as previewed)
| File | Change |
|---|---|
| `backend/requirements/base.txt` | +4 direct dependencies |
| `backend/app/core/config.py` | +10 optional settings, +3 validators (no behaviour change for existing settings) |
| `backend/tests/test_config.py` | +19 test cases |
| `.env.example` | documented optional variables; `COOKIE_SECURE=false` with an HTTP/HTTPS warning |
| `docker-compose.yml` | pass 8 variables to the backend with safe defaults |
| `docs/deployment/cookies-and-https.md` | **new**, text proposed below |
| `CHANGELOG.md`, `README.md` | one entry; one link line |

**Not touched:** any route, model, migration, Dockerfile, frontend file, CI workflow, `.env`, or any other application code. The new packages are installed in the image by the existing `pip install -r` line but are **not imported anywhere** until BC-T2/BC-T3.

## Behaviour after BC-T1
- An existing `.env` keeps working unchanged: every new variable is optional.
- The refresh cookie does not exist yet (BC-T7), so `COOKIE_SECURE` has no runtime effect in BC-T1. Its default is `false` in every environment, so nothing breaks over HTTP.
- Out-of-range or malformed values fail at startup with a clear validation error (same fail-fast style as `SECRET_KEY`).

## Exact diffs

### `backend/requirements/base.txt`
```diff
--- a/backend/requirements/base.txt
+++ b/backend/requirements/base.txt
@@ -1,3 +1,3 @@
-# Runtime dependencies for the backend (Phase 2 scope only; add as features land).
+# Runtime dependencies for the backend (add only as features land).
 fastapi>=0.115,<1.0
 uvicorn[standard]>=0.30,<1.0
@@ -7,2 +7,7 @@
 alembic>=1.13,<2.0
 psycopg[binary]>=3.2,<4.0
+# Authentication and API hardening (Phase 3 / BC-T1; first used from BC-T2/BC-T3)
+argon2-cffi>=25.1,<26      # Argon2id password hashing
+PyJWT>=2.10,<3             # access tokens
+slowapi>=0.1.9,<0.2        # rate limiting
+email-validator>=2.2,<3    # EmailStr validation (no DNS lookups)
```

### `backend/app/core/config.py`
```diff
--- a/backend/app/core/config.py
+++ b/backend/app/core/config.py
@@ -3,4 +3,6 @@
 from __future__ import annotations
 
+import ipaddress
+import re
 from functools import lru_cache
 from pathlib import Path
@@ -12,4 +14,7 @@
 # Repository-root .env (local development). Absent inside containers, where variables are injected.
 _ROOT_ENV = Path(__file__).resolve().parents[3] / ".env"
+
+# slowapi/limits syntax subset we allow, e.g. "5/minute".
+_RATE_LIMIT = re.compile(r"^[1-9][0-9]{0,5}/(second|minute|hour|day)$")
 
 # Values that must never be accepted as a real secret (they appear in docs/examples).
@@ -42,4 +47,20 @@
     live_capture_enabled: bool = False
 
+    # --- Authentication and API limits (consumed from BC-T2 onward) ---
+    access_token_minutes: int = Field(default=15, ge=1, le=60)
+    refresh_token_days: int = Field(default=7, ge=1, le=30)
+    # Keep False while the app is served over plain HTTP: browsers drop Secure cookies on HTTP, which
+    # would silently break session refresh. Set True only after HTTPS is deployed AND verified
+    # (docs/deployment/cookies-and-https.md, DECISIONS D-024).
+    cookie_secure: bool = False
+    login_max_failures: int = Field(default=5, ge=3, le=20)
+    login_lock_minutes: int = Field(default=15, ge=1, le=1440)
+    auth_rate_limit: str = "5/minute"
+    password_min_length: int = Field(default=12, ge=12, le=128)
+    export_max_rows: int = Field(default=50_000, ge=1, le=1_000_000)
+    max_json_body_bytes: int = Field(default=1_048_576, ge=1_024, le=10_485_760)
+    # Reverse proxies whose X-Forwarded-For is trusted (comma-separated CIDRs). Empty = trust none (D-028).
+    trusted_proxy_cidrs: Annotated[list[str], NoDecode] = Field(default_factory=list)
+
     # Filesystem roots (gitignored directories). Datasets/models are never downloaded or committed.
     data_root: Path = Path("data")
@@ -59,4 +80,32 @@
             raise ValueError("CORS_ORIGINS must list explicit origins; '*' is not allowed")
         return value
+
+    @field_validator("auth_rate_limit")
+    @classmethod
+    def _valid_rate_limit(cls, value: str) -> str:
+        if not _RATE_LIMIT.match(value):
+            raise ValueError("AUTH_RATE_LIMIT must look like '5/minute' (second|minute|hour|day)")
+        return value
+
+    @field_validator("trusted_proxy_cidrs", mode="before")
+    @classmethod
+    def _split_cidrs(cls, value: object) -> object:
+        if isinstance(value, str):
+            return [item.strip() for item in value.split(",") if item.strip()]
+        return value
+
+    @field_validator("trusted_proxy_cidrs")
+    @classmethod
+    def _valid_cidrs(cls, value: list[str]) -> list[str]:
+        normalised: list[str] = []
+        for item in value:
+            try:
+                network = ipaddress.ip_network(item, strict=False)
+            except ValueError as exc:
+                raise ValueError(f"TRUSTED_PROXY_CIDRS has an invalid entry: {item!r}") from exc
+            if network.prefixlen == 0:
+                raise ValueError("TRUSTED_PROXY_CIDRS must not trust every address (/0)")
+            normalised.append(str(network))
+        return normalised
 
     @field_validator("secret_key")
```

### `.env.example`
```diff
--- a/.env.example
+++ b/.env.example
@@ -17,4 +17,19 @@
 # DOCS_ENABLED=false
 
+# --- Authentication (used from Phase 3; safe defaults shown, all optional) -----------------
+# Refresh-cookie "Secure" flag. KEEP false while the app is served over plain HTTP: browsers drop Secure
+# cookies on HTTP, which silently breaks session refresh. Set true ONLY after HTTPS is deployed AND
+# verified (see docs/deployment/cookies-and-https.md). Over plain HTTP, passwords and tokens are NOT
+# encrypted on the wire: use a trusted network or VPN until HTTPS is in place.
+COOKIE_SECURE=false
+ACCESS_TOKEN_MINUTES=15
+REFRESH_TOKEN_DAYS=7
+LOGIN_MAX_FAILURES=5
+LOGIN_LOCK_MINUTES=15
+AUTH_RATE_LIMIT=5/minute
+EXPORT_MAX_ROWS=50000
+# Reverse proxies whose X-Forwarded-For header is trusted (comma-separated CIDRs). Empty = trust none.
+TRUSTED_PROXY_CIDRS=
+
 # --- Database (REQUIRED) -----------------------------------------------------------------
 # Used by docker compose to create the database and by the backend to connect.
```

### `docker-compose.yml`
```diff
--- a/docker-compose.yml
+++ b/docker-compose.yml
@@ -11,4 +11,12 @@
   CORS_ORIGINS: ${CORS_ORIGINS:-}
   LIVE_CAPTURE_ENABLED: "false"   # live capture needs the separate opt-in collector (not part of Phase 2)
+  COOKIE_SECURE: ${COOKIE_SECURE:-false}   # keep false on plain HTTP; see docs/deployment/cookies-and-https.md
+  ACCESS_TOKEN_MINUTES: ${ACCESS_TOKEN_MINUTES:-15}
+  REFRESH_TOKEN_DAYS: ${REFRESH_TOKEN_DAYS:-7}
+  LOGIN_MAX_FAILURES: ${LOGIN_MAX_FAILURES:-5}
+  LOGIN_LOCK_MINUTES: ${LOGIN_LOCK_MINUTES:-15}
+  AUTH_RATE_LIMIT: ${AUTH_RATE_LIMIT:-5/minute}
+  EXPORT_MAX_ROWS: ${EXPORT_MAX_ROWS:-50000}
+  TRUSTED_PROXY_CIDRS: ${TRUSTED_PROXY_CIDRS:-}
 
 services:
```

### `backend/tests/test_config.py`
```diff
--- a/backend/tests/test_config.py
+++ b/backend/tests/test_config.py
@@ -49,2 +49,61 @@
     assert _settings(environment="development").api_docs_enabled is True
     assert _settings(environment="production", docs_enabled=True).api_docs_enabled is True
+
+
+def test_auth_defaults_are_conservative_and_http_safe() -> None:
+    s = _settings()
+    assert s.cookie_secure is False  # plain HTTP is the only verified deployment (D-024)
+    assert (s.access_token_minutes, s.refresh_token_days) == (15, 7)
+    assert (s.login_max_failures, s.login_lock_minutes) == (5, 15)
+    assert s.auth_rate_limit == "5/minute"
+    assert s.password_min_length == 12
+    assert s.export_max_rows == 50_000
+    assert s.trusted_proxy_cidrs == []
+
+
+@pytest.mark.parametrize("environment", ["development", "test", "production"])
+def test_cookie_secure_defaults_to_false_in_every_environment(environment: str) -> None:
+    assert _settings(environment=environment).cookie_secure is False
+
+
+def test_cookie_secure_can_be_enabled_explicitly() -> None:
+    assert _settings(environment="production", cookie_secure=True).cookie_secure is True
+
+
+@pytest.mark.parametrize(
+    ("field", "value"),
+    [
+        ("access_token_minutes", 0),
+        ("access_token_minutes", 61),
+        ("refresh_token_days", 31),
+        ("password_min_length", 11),
+        ("login_max_failures", 2),
+        ("export_max_rows", 0),
+        ("max_json_body_bytes", 10),
+    ],
+)
+def test_out_of_range_auth_settings_are_rejected(field: str, value: int) -> None:
+    with pytest.raises(ValidationError):
+        _settings(**{field: value})
+
+
+@pytest.mark.parametrize("value", ["5", "5/minutes", "0/minute", "abc", "5/ minute", "5/minute;x"])
+def test_malformed_rate_limit_is_rejected(value: str) -> None:
+    with pytest.raises(ValidationError):
+        _settings(auth_rate_limit=value)
+
+
+@pytest.mark.parametrize("value", ["10/second", "100/hour", "1/day", "5/minute"])
+def test_valid_rate_limit_is_accepted(value: str) -> None:
+    assert _settings(auth_rate_limit=value).auth_rate_limit == value
+
+
+def test_trusted_proxy_cidrs_parsed_and_normalised() -> None:
+    s = _settings(trusted_proxy_cidrs="10.0.0.0/8, 172.18.0.5, fd00::/8")
+    assert s.trusted_proxy_cidrs == ["10.0.0.0/8", "172.18.0.5/32", "fd00::/8"]
+
+
+@pytest.mark.parametrize("value", ["0.0.0.0/0", "::/0", "not-an-ip", "10.0.0.0/33"])
+def test_trusted_proxy_cidrs_reject_invalid_or_match_all(value: str) -> None:
+    with pytest.raises(ValidationError):
+        _settings(trusted_proxy_cidrs=value)
```

### `docs/deployment/cookies-and-https.md` (new file, proposed text)
````markdown
# Cookies and HTTPS

## Current state (verified)
The deployment verified so far serves the application through nginx on **port 8080 over plain HTTP**.
**HTTPS has not been deployed or verified.**

## What this means
- Over HTTP, passwords, access tokens and the refresh cookie travel **unencrypted**. Anyone who can observe the
  network path can read them. Use the application only on a trusted network or behind a VPN until HTTPS is in place.
- `COOKIE_SECURE` controls the `Secure` attribute of the refresh cookie. It **defaults to `false`** in every
  environment. Browsers refuse to store a `Secure` cookie received over HTTP, so setting it to `true` on an
  HTTP deployment would silently break session refresh.
- The cookie is always `HttpOnly` and `SameSite=Strict`, and is scoped to `/api/v1/auth`, regardless of this setting.

## HTTPS is required before enabling `Secure` cookies in production
1. Put a TLS-terminating reverse proxy in front of the frontend service (the application does not terminate TLS).
2. Verify it: `curl -I https://<your-host>/api/v1/system/health` returns `200` with a valid certificate.
3. Only then set `COOKIE_SECURE=true` in `.env` and restart the backend.
4. Verify it: after login, the `Set-Cookie: ns_refresh=...` response header contains `Secure`, and a page reload
   keeps the session.
5. Record the result in `PROJECT_STATUS.md` (until then the HTTPS path is **unverified**).

While `ENVIRONMENT=production` and `COOKIE_SECURE=false`, the backend logs a WARNING at startup (added in BC-T7,
when the cookie is introduced).
````

### `CHANGELOG.md` (under `[Unreleased]`) and `README.md`
```diff
+ ### Added (Phase 3 - backend core, BC-T1)
+ - Dependencies for authentication and hardening: argon2-cffi, PyJWT, slowapi, email-validator.
+ - Optional authentication/limit settings with safe defaults; `COOKIE_SECURE` defaults to false (HTTP deployment).
+ - `docs/deployment/cookies-and-https.md`.
```
README: one line in the Documents table linking `docs/deployment/cookies-and-https.md`.

## Verification planned at preview time (outcome: see the implementation record at the top)
`make check`; `make audit` (pip-audit and npm audit); `make compose-config`; image build and CI on a pull request;
start the stack with your existing `.env` and confirm `/api/v1/system/ready` is still healthy.
