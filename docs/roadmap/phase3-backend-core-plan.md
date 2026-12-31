# Phase 3 — Backend Core: Audit and Implementation Plan

Status: **Plan. BC-T1 (PR #1, `b049fcf`), BC-T2 (PR #3, `3f6a8ac`) and BC-T3 (PR #5, `97ff061`) and BC-T4 (PR #7, `7e8039f`) and BC-T5 (PR #9, `1606a43`) and BC-T6 (PR #10, `a60695e`) are implemented and merged to `main` (BC-T1 and BC-T2 on 2026-12-20, BC-T3 on 2026-12-22, BC-T4 on 2026-12-23, BC-T5 on 2026-12-25, BC-T6 on 2026-12-26; BC-T6 is not deployed); BC-T7…BC-T15 are NOT STARTED.** Date: 2026-12-19 (status lines updated 2026-12-29).
Audited revision: GitHub `nikkhoo/NetSentinel-AI` `main` @ `c9b7128` (2026-12-15); the findings below describe that revision, not the current `main`.
Decisions referenced are in [`/DECISIONS.md`](../../DECISIONS.md). Decision statuses as in `DECISIONS.md` (user, 2026-12-19 and 2026-12-22): **Accepted:** D-021 and D-022 (2026-12-22, text unchanged); D-030 (2026-12-22, BC-T4 details); D-023; D-024 (with modification: authentication must not be exposed to public users over plain HTTP, HTTPS verified before production authentication); D-025; D-027; D-029; D-028 (accepted, **trusted-proxy CIDR verification on the Ubuntu deployment pending**). **Proposed:** D-026 (kept Proposed; trust-store change must not be modified; reason unconfirmed). Plan and BC-T1 were reviewed on branch `review/phase3-backend-core-plan` and merged by PR #1.

Scope per user directive (2026-12-19): authentication, RBAC, user management, alerts, filtering/pagination/status,
dashboard and system endpoints, validation/security, migrations, tests. **Out of scope:** ML, PCAP/flow processing,
frontend pages, live capture (rule 7).

---

## 1. Audit: what exists and what does not

Method: shallow clone of GitHub `main`, compared with the earlier sandbox copy; read all backend sources; re-ran
the suite; queried GitHub Actions. No `.env` was read or printed.

### 1.1 Implemented and verified

| Area | Evidence |
|---|---|
| Config that fails fast (`DATABASE_URL`, `SECRET_KEY` required; placeholder/short secrets rejected; no `*` CORS; live capture off) | `backend/tests/test_config.py` (7 tests) |
| Structured JSON logging, request IDs, RFC 7807 errors, security headers, CORS allow-list, docs off in production | `backend/tests/test_api_basics.py` (10 tests) |
| `GET /api/v1/system/health`, `GET /api/v1/system/ready` (503 without DB, no leakage) | same + `test_database.py` |
| SQLAlchemy 2.0 sync engine, `get_db` dependency, Alembic env, migration `0001` (roles seeded; **no default users**) | `test_database.py` (6 tests, real PostgreSQL 16), drift test |
| Tables: `roles, users, refresh_tokens, audit_logs, system_events, app_settings` | migration + constraint tests |
| Import-boundary and repo-hygiene tests | `tests/` (6 tests) |
| Docker images build; stack healthy; `/system/ready` 200 through nginx | **GitHub Actions run 49521776835 (2026-12-15): all 4 jobs success** (`compose-smoke` verified by me via `gh`); also user-reported local deployment |
| Re-run on the GitHub clone at audit time (`c9b7128`; the suite is now 80 passed with PostgreSQL after BC-T1) | `pytest` 33 passed / 0 skipped (local PostgreSQL 16); `ruff check` + `ruff format --check` clean |

### 1.2 Present but unused (tables or empty packages, no behaviour)

`users`, `refresh_tokens`, `audit_logs`, `system_events`, `app_settings` tables have no code reading or writing them.
`backend/app/{security,services,repositories,schemas}/` contain only `__init__.py`. Only 2 routes exist (both public).

### 1.3 Missing (all of Phase 3 scope)

- Password hashing, JWT, refresh-token rotation, cookies, login lockout, rate limiting, bootstrap-admin command.
- RBAC (no permission model, no auth dependency, so **no route is protected**).
- Audit-log writer, system-event writer, users API, alerts tables/models/API, export, dashboard/system-stat endpoints.
- Pagination/filter/sort helpers, strict query-parameter rejection, JSON body-size guard.
- Dependencies: none of `argon2-cffi`, `PyJWT`, `slowapi`, `email-validator` is in `backend/requirements/base.txt`.

### 1.4 Discrepancies and design gaps found by the audit

| # | Finding | Impact | Handling |
|---|---|---|---|
| F1 | **`LICENSE` on GitHub contains unresolved merge-conflict markers** (`<<<<<<< HEAD … =======`): my "All rights reserved" placeholder and a GitHub-generated MIT text ("Copyright (c) 2026 mmdr") are both in the file | Invalid licence file; contradicts accepted D-018 unless MIT was intentional | **Resolved on the review branch** (restored to the D-018 placeholder per user decision 2026-12-19; not yet merged to `main`) |
| F2 | `docker/backend.Dockerfile` changed in `c9b7128`: `apt-get install ca-certificates` + `pip --use-feature=truststore` | Reasonable (commit says "SSL certificate handling") but undocumented | Recorded as D-026 (Proposed); no action |
| F3 | `PROJECT_STATUS.md`/`ROADMAP.md` still say CI "never run" and Docker "never built" | Outdated | Corrected in this session (see §9) |
| F4 | ROADMAP numbering: its "Phase 3" is the **ML pipeline**; the directive's "Phase 3" is **backend core** | Ambiguous phase names; the original plan put backend work in Phase 5 | D-023 (Accepted) + labelled in ROADMAP |
| F5 | DB design makes `security_alerts` reference `traffic_flows`, `ingestion_jobs`, `model_versions` — **tables that do not exist yet** | Alerts migration cannot declare those FKs now | D-025: nullable link columns now, FK constraints added by the migrations that create those tables |
| F6 | Alert design has no `src_ip`/`dst_ip` columns, yet the API filters by IP and the example payload returns them; flows are retention-limited | Cannot filter/search efficiently; alerts not self-contained | D-025: denormalised network columns on alerts |
| F7 | Sorting by `severity` as text is alphabetical (`critical < high < informational …`) | Wrong order | D-025: generated `severity_rank` column |
| F8 | FastAPI **ignores unknown query parameters** by default; design says reject with 422 | Typos silently return unfiltered data | Strict-query dependency (BC-T2) |
| F9 | Behind nginx every client has the proxy's IP; uvicorn is started without `--proxy-headers` | Per-IP rate limiting would throttle **all users together**; audit IPs would be wrong | D-028; verification needed on the real deployment |
| F10 | Refresh cookie with `Secure` is dropped by browsers over plain HTTP; the Ubuntu deployment on port 8080 over plain HTTP is **user-reported and has not been independently verified by me**, and HTTPS is not verified | Enabling `Secure` now would silently break session refresh | D-024 (revised): `COOKIE_SECURE` defaults to **false** everywhere; HTTPS must be verified before it is enabled in production; startup WARNING in production while false (BC-T7); documented in `docs/deployment/cookies-and-https.md` (BC-T1) |
| F11 | Role claims in a JWT go stale (demoted or deactivated user keeps access up to 15 min) | RBAC lag | D-024: token carries only `sub`; user and role are loaded from the DB on every request |
| F12 | Failed-login and denied-access audit rows must persist although the request returns an error | Audit row lost on rollback | Audit writer commits in its own short transaction (BC-T5) |
| F13 | Dashboard design lists flow/model metrics that have no data source yet | Risk of fake zeros | D-029: do not register endpoints without a real data source; nullable fields where the endpoint is real but one field is not |
| F14 | Python dependencies are ranges, not a lockfile; `pytest` shows a Starlette `httpx` deprecation warning | Reproducibility | Carried over; new deps get bounded ranges and are `pip-audit`ed |

---

## 2. Cross-cutting rules (apply to every task)

1. **Layering (D-001, enforced by `tests/test_import_boundaries.py`):** `api` → `services` → `repositories` → `models`; `api` never imports `repositories` or `models`; `schemas` (Pydantic) are separate from ORM models; no ORM object leaves the service layer. The existing boundary test already encodes this; tests must still pass.
2. **Authentication:** every route requires a valid access token **except** an explicit allow-list: `GET /system/health`, `GET /system/ready`, `POST /auth/login`, `POST /auth/refresh`. A route-table test fails if any other route lacks an auth dependency.
3. **Validation:** Pydantic models with `extra="forbid"`; bounded string lengths; enums for closed sets; UUID path params; JSON body ≤ 1 MiB; list endpoints `page_size ≤ 200`; sort fields from a whitelist; LIKE patterns escaped.
4. **Errors:** RFC 7807 only; generic messages for auth failures; no stack traces, SQL, hostnames or token material in responses or logs.
5. **Logging:** never log passwords, tokens, refresh cookies, or request bodies of auth routes. A test logs in and asserts the log output contains none of them.
6. **Audit:** every auth event, user change, alert status change, export (including **denied** export attempts) writes an `audit_logs` row: actor, action, resource, outcome, client IP, user agent, small details dict (never secrets).
7. **Migrations:** one reversible Alembic migration per logical change; `upgrade → downgrade → upgrade` and the model/migration drift test must pass on real PostgreSQL; timestamps `timestamptz` (UTC).
8. **Dependencies:** add only those listed in BC-T1; bounded ranges; run `pip-audit`; do not add anything else without a new decision.
9. **Docs-honesty:** endpoints, tables and tests are described as existing only after they exist and pass.
10. **No secrets:** `.env` is never read, printed or modified by agents; tests use generated values.

### Permission model (D-027, Accepted)

Permissions are explicit strings mapped to roles in `app/security/permissions.py`; routes declare the permission, not the role.

| Permission | Viewer | Analyst | Admin |
|---|:--:|:--:|:--:|
| `dashboard:read`, `alerts:read`, `system:info` | ✔ | ✔ | ✔ |
| `alerts:write` (acknowledge, status, comment) | ✖ | ✔ | ✔ |
| **`data:export`** | **✖** | ✔ | ✔ |
| `users:manage` | ✖ | ✖ | ✔ |
| `system:admin` (stats, events, audit logs) | ✖ | ✖ | ✔ |

Viewer export denial is enforced server-side, returns 403, **and is audited** as `outcome="denied"`. This implements D-020.

---

## 3. Endpoint summary (target end state of Phase 3)

| Method & path | Permission | Task |
|---|---|---|
| `POST /auth/login` (public, rate-limited) | – | BC-T7 |
| `POST /auth/refresh` (cookie, rate-limited, CSRF-guarded) | – | BC-T7 |
| `POST /auth/logout`, `GET /auth/me`, `POST /auth/change-password` | any authenticated | BC-T7 |
| `GET /users`, `POST /users`, `GET /users/{id}`, `PATCH /users/{id}` | `users:manage` | BC-T9 |
| `POST /users/{id}/deactivate`, `POST /users/{id}/activate`, `POST /users/{id}/reset-password` | `users:manage` | BC-T9 |
| `GET /alerts`, `GET /alerts/{id}`, `GET /alerts/stats` | `alerts:read` | BC-T11 |
| `POST /alerts/{id}/acknowledge`, `PATCH /alerts/{id}/status`, `POST /alerts/{id}/comments` | `alerts:write` | BC-T11 |
| `GET /alerts/export?format=csv\|json` | **`data:export`** | BC-T12 |
| `GET /dashboard/summary`, `/alerts-by-severity`, `/attack-categories`, `/alert-timeseries`, `/detection-activity`, `/recent-events` | `dashboard:read` | BC-T13 |
| `GET /system/info` | `system:info` | BC-T13 |
| `GET /system/stats`, `/system/events`, `/system/audit-logs` | `system:admin` | BC-T13 |

**Deliberately not registered in this phase** (no data source exists; D-029): `/dashboard/traffic-timeseries`,
`/dashboard/model-performance`, `/traffic/*`, `/models/*`, `/datasets/*`, `/experiments/*`, `/reports/*`,
`/system/settings` (no consumer yet). An unregistered route answers 404, which is honest; a stub returning zeros would not be.

---

## 4. Ordered task list

Task IDs use prefix **BC** ("backend core"). Dependencies are listed per task. Priority: P0 required, P1 needed for
the phase goal, P2 optional.

### BC-T1 — Dependencies and settings (P0)
- **Depends on:** nothing.
- **Modify:** `backend/requirements/base.txt`, `backend/app/core/config.py`, `.env.example`, `docker-compose.yml` (pass new env vars), `backend/tests/test_config.py`, `CHANGELOG.md`, `README.md` (link only).
- **Create:** `docs/deployment/cookies-and-https.md` (current HTTP state, risks, steps to enable HTTPS and then `COOKIE_SECURE=true`). Exact changes: [`bc-t1-change-preview.md`](bc-t1-change-preview.md).
- **Dependencies added (4):** `argon2-cffi>=25.1,<26` (Argon2id), `PyJWT>=2.10,<3` (access tokens; chosen over python-jose, which has had repeated CVEs), `slowapi>=0.1.9,<0.2` (D-006 rate limiting), `email-validator>=2.2,<3` (Pydantic `EmailStr`; DNS deliverability checks stay off). Versions seen on PyPI today: 25.1.0, 2.15.1, 0.1.10, 2.4.0. No `python-multipart` (login is JSON); no `PyYAML` at runtime yet.
- **New settings (all optional, safe defaults):** `ACCESS_TOKEN_MINUTES=15`, `REFRESH_TOKEN_DAYS=7`, `COOKIE_SECURE` (default **`false` in every environment**; set `true` only after HTTPS is deployed and verified, D-024), `LOGIN_MAX_FAILURES=5`, `LOGIN_LOCK_MINUTES=15`, `AUTH_RATE_LIMIT=5/minute`, `PASSWORD_MIN_LENGTH=12`, `EXPORT_MAX_ROWS=50000`, `TRUSTED_PROXY_CIDRS` (default empty), `MAX_JSON_BODY_BYTES=1048576`.
- **Security:** validators reject `ACCESS_TOKEN_MINUTES > 60`, `PASSWORD_MIN_LENGTH < 12`, malformed `AUTH_RATE_LIMIT`, and `TRUSTED_PROXY_CIDRS` entries that are invalid, have host bits set, or are too broad (IPv4 broader than /8, IPv6 broader than /16; so `/0` is rejected); the JWT signing key is `SECRET_KEY` (already required, ≥ 32 chars, placeholder-checked).
- **Tests:** extend `test_config.py` (defaults, bounds, `COOKIE_SECURE` default per environment); `pip-audit` on the new set.
- **Acceptance:** app still starts with the existing `.env`; `make check` passes; `pip-audit` clean or findings triaged; CI green.
- **Status (2026-12-20):** implemented (commits `3b8dae5` and follow-up `0f2fe45`) and squash-merged to `main` as `b049fcf` (PR #1); sandbox checks and CI on the PR commits and on `main` passed (see `PROJECT_STATUS.md`). **Not verified:** startup with the user's real `.env`, HTTPS, proxy CIDRs on the Ubuntu server.

### BC-T2 — API plumbing (P0)
- **Depends on:** BC-T1.
- **Create:** `app/api/deps.py` (pagination, strict query params, client IP), `app/schemas/common.py` (`Page[T]`, `PageParams`, `SortParam`), `app/core/body_limit.py` (ASGI JSON body-size guard), `app/core/ratelimit.py` (limiter + RFC 7807 429 handler with `Retry-After`).
- **Modify:** `app/main.py`, `app/core/errors.py` (429, 413, 409 titles).
- **Behaviour:** `page` ≥ 1, `page_size` 1–200 default 50; response `{items,total,page,page_size}`; unknown query params → 422 listing the offending names; invalid sort field → 422; request body over limit → 413 problem+json; client IP taken from `X-Forwarded-For` only when the direct peer is in `TRUSTED_PROXY_CIDRS` (D-028).
- **Security:** spoofed `X-Forwarded-For` from an untrusted peer is ignored; limiter errors never reveal other users' keys.
- **Tests:** unit tests on a probe app: pagination bounds, unknown param rejection, oversized body, XFF trusted/untrusted, 429 shape and header.
- **Acceptance:** all new tests pass; the existing suite still passes (baseline on `main` @ `b049fcf`: **80 passed, 0 skipped** with PostgreSQL 16 in the sandbox; 74 passed, 6 skipped without a database).
- **Status (2026-12-20):** implemented and squash-merged to `main` as `3f6a8ac` (PR #3). Sandbox: 143 passed, 0 skipped with PostgreSQL 16 (137 passed, 6 skipped without); ruff, strict mypy, import-boundary and hygiene tests clean; `pip-audit` clean. CI: pull_request run 50658090015 and push run 50658930965 both success. **Deviations:** client-IP logic in `app/core/client_ip.py`; `MAX_PAGE` cap; dedicated `RateLimitExceeded` handler; strict-query and limiter helpers are opt-in and not yet attached to real routes. **Not verified:** nginx `X-Forwarded-For` path and trusted-proxy CIDRs on the Ubuntu server (D-028), Uvicorn `--proxy-headers` interaction (open design question for BC-T15), deployment, HTTPS, real `.env`.

### BC-T3 — Password and token primitives (P0)
- **Depends on:** BC-T1.
- **Create:** `app/security/passwords.py`, `app/security/tokens.py`, `app/security/policy.py`.
- **Behaviour:** `hash_password` (Argon2id, library defaults = RFC 9106 low-memory profile), `verify_password`, `needs_rehash`, `dummy_verify()` for unknown-user timing equalisation; password policy: length 12–128, must not equal or contain username or e-mail local part, rejects whitespace-only; access token = JWT HS256 with `sub, iat, exp, jti, iss="netsentinel", aud="netsentinel-api"`, algorithm pinned on decode, `exp/iat/sub/iss/aud` required; refresh token = 256-bit `secrets.token_urlsafe`, stored as SHA-256 hex (fast hash is appropriate for high-entropy random tokens).
- **Security:** `alg=none` and algorithm-confusion tokens rejected; constant-time comparison; no token or hash ever logged.
- **Tests:** hash round-trip, wrong password, rehash flag, hash string starts with `$argon2id$`; JWT valid/expired/tampered/wrong-aud/wrong-iss/`alg=none`/missing-claim; policy table of accepted/rejected passwords; refresh token uniqueness and hash stability.
- **Acceptance:** tests pass; mypy strict clean.
- **Approved implementation details (user, 2026-12-20; no new decision, D-030 not created):**
  1. Argon2id via `argon2.profiles.RFC_9106_LOW_MEMORY` set explicitly (t=3, m=64 MiB, p=4), not library defaults.
  2. The username / e-mail-local-part containment check applies only when the compared part has at least 4 characters; comparison is NFKC + casefold (case-insensitive).
  3. NFC normalization is applied consistently before hashing and verification; NUL and other control characters (Unicode category Cc) are rejected by the policy.
  4. Maximum 128 Unicode code points, enforced at hashing and at verification; oversized input is rejected (verification returns False without calling Argon2), never truncated.
  5. JWT clock leeway is zero seconds.
  6. No JWT `typ` header is added or required.
  7. `SECRET_KEY` is used directly as the HS256 key (minimum 32 bytes enforced).
  8. Access tokens larger than 2 KiB are rejected before decoding.
  9. `tests/test_import_boundaries.py` gains a rule: `app.security` must not import `app.api`, `app.services`, `app.repositories` or `app.models`.
- **Password-length requirement:** the 12-character minimum is a **project requirement**, kept unchanged (configuration may raise it, never lower it). **No compliance with NIST SP 800-63B-4 is claimed** for single-factor passwords.
- **Capacity note:** each hash or verification uses about 64 MiB and about 100 ms in the sandbox; the Compose files set no memory limit and no login concurrency cap. Measure under load before BC-T7 exposes login.
- **Status (2026-12-22):** implemented and **squash-merged to `main` as `97ff061` (PR #5)**; GitHub Actions: pull_request run 50833562857 (head `c32d80a`) and push run 51029447481 (`main` @ `97ff061`) both passed all four jobs (`audit` is advisory). Sandbox: 304 passed, 0 skipped with PostgreSQL 16 (298 passed, 6 skipped without; baseline 143/137 plus 161 new tests, 111 in the first commit and 50 in the security follow-up); ruff, ruff format, strict mypy, import-boundary and hygiene tests clean; `pip-audit` clean; `docker compose config -q` valid for base, dev and prod (with dummy environment values passed on the command line, `.env` not touched). **Deviations:** `ExpiredAccessTokenError` subclasses `InvalidAccessTokenError` for auditing only; `exp`/`iat` are checked manually because PyJWT cannot take an injected clock; `aud` as a list is rejected; refresh-token helpers reject malformed input before hashing. **Not verified:** Docker image imports on the Ubuntu server, deployment, HTTPS, the real `.env`, production Argon2 load testing. F5 and F3 remain hard BC-T7 prerequisites and are **not implemented**. Nothing is attached to routes (BC-T7/BC-T8).
- **Security follow-up (independent review of PR #5, approved by the user 2026-12-21):**
  - **F1:** lone surrogates and Unicode noncharacters are a policy violation (`INVALID_CHARACTERS`); `hash_password` raises `InvalidPasswordCharactersError` (a `ValueError`); `verify_password` returns False (also on `UnicodeEncodeError`). Without this a surrogate crashed hashing with `UnicodeEncodeError`.
  - **F2:** non-ASCII access tokens are rejected with `InvalidAccessTokenError` before PyJWT is called; the 2 KiB limit is kept (for ASCII, characters equal bytes).
  - **F4:** `iat` must be non-negative; the lifetime (`exp - iat`) may not exceed **60 minutes** (`MAX_ACCESS_TOKEN_LIFETIME`), also enforced in `create_access_token`; datetime conversion errors become `InvalidAccessTokenError`. The review proposed 24 hours, but the existing design caps `ACCESS_TOKEN_MINUTES` at 60 (`Settings`, D-024 specifies 15), so the shorter existing limit applies.
  - **F6:** raw input longer than `MAX_RAW_PASSWORD_LENGTH = 4 * 128 = 512` code points is rejected before NFC normalization in the policy, `hash_password` and `verify_password`. **The review's 3x bound is wrong:** U+1F82 has a 4-code-point decomposition, so four raw code points can normalise to one (tested), and 3x would reject a valid 128-character password. 4 is the exact maximum for Unicode 15.1, and a test re-derives it from `unicodedata` so a Unicode upgrade cannot silently invalidate it. Passwords are never truncated.
- **Deferred to BC-T7 (hard prerequisites, not implemented in BC-T3; historical note: the F3/F5 primitives were implemented later and merged as `17cb7c7` (PR #12), see "F3/F5 implementation" below; BC-T7 integration, login rate limiting and load testing remain open):**
  - **F5, Argon2 resource exhaustion** (each hash or verify is about 64 MiB and 100 ms; the sync code would run in about 40 threadpool threads, and the Compose files set no memory limit): bounded hash/verify concurrency (a module-level semaphore); a configurable limit (for example `AUTH_HASH_CONCURRENCY`, default 2-4); overload behaviour of **503 with `Retry-After`**; a Docker `mem_limit` sized to the cap plus headroom; login rate limiting through the BC-T2 limiter (counters are in memory per process, so keep one process); and **load testing before login is enabled**.
  - **F3, dummy-hash warm-up:** `dummy_verify` hashes lazily, so the first call takes about twice as long (measured 230 ms against 115 ms). BC-T7 must warm the dummy hash at start-up or compute it once under a lock. No lifecycle change is made in BC-T3.
  - **Short-circuit timing:** `verify_password` returns early, without Argon2, for oversized or invalid input. The BC-T7 login service must validate the password shape and give the identical 401 before the user lookup, or equalise with `dummy_verify`, so the early return cannot reveal whether a user exists.

### BC-T4 — Auth data layer: migration 0002, repositories (P0)
- **Depends on:** BC-T3.
- **Create:** `alembic/versions/…_0002_auth_extensions.py`, `app/repositories/users.py`, `app/repositories/refresh_tokens.py`, `app/schemas/users.py` (user read model, no hash field).
- **Modify:** `app/models/auth.py`.
- **Migration 0002:** `users.must_change_password boolean not null default false`; `refresh_tokens.replaced_by uuid null` (rotation chain) and `refresh_tokens.user_agent text null`. Everything else needed already exists.
- **Behaviour:** get by id/username/email (case-insensitive), create, update, list with filters, row-lock helper (`SELECT … FOR UPDATE`) for the last-admin rule; refresh-token insert, lookup by hash, revoke one, revoke family, revoke all for user.
- **Tests (real PostgreSQL):** up/down/up, drift test, repository CRUD, case-insensitive uniqueness, cascade of tokens on user delete.
- **Acceptance:** migration reversible; drift test passes; repository tests pass.
- **Approved implementation details (user, 2026-12-22; recorded as D-030):**
  1. Usernames are case-insensitive: NFC and lower case on write, `lower(username) = lower(:v)` on lookup, unique index `uq_users_username_lower`. Migration `0002` stops with an explicit error if existing usernames collide when lower-cased; it never merges, renames or rewrites accounts (the older case-sensitive `uq_users_username` is kept).
  2. `refresh_tokens.replaced_by` is a self-FK to `refresh_tokens.id`, `ON DELETE SET NULL`; an index `ix_refresh_tokens_replaced_by` is added because the parent delete scans it.
  3. `UserRepository.record_failed_login` and `reset_failed_logins` are atomic single statements that leave `updated_at` unchanged; lockout policy stays in BC-T7.
  4. Repositories flush and never commit (duplicates are detected inside a savepoint); services own the commit. The BC-T5 audit writer keeps its own short transaction (F12).
  5. `user_agent`: control characters and lone surrogates removed, cut to 1024 characters, plus a database CHECK.
  6. `RefreshTokenRepository.rotate` claims the old token with one `UPDATE … WHERE revoked_at IS NULL AND expires_at > :now`; a concurrent rotation blocks on the row lock and is reported `REUSED`. `revoke`, `revoke_family` and `revoke_all_for_user` are conditional updates. Reuse handling (revoking the family, auditing) is BC-T7 policy. **All or nothing on failure (added 2026-12-23 after review of PR #7):** the claim, the successor insert and the `replaced_by` link run in one savepoint owned by `rotate()`; any exception rolls the whole rotation back, so a caller that catches it and commits cannot persist a revocation without a successor. The caller's own transaction is neither committed nor rolled back by `rotate()`.
  7. Lists use an allow-listed sort (`username`, `email`, `created_at`, `last_login_at`, with an id tie-break), escaped `LIKE` search (at most 100 characters) and `limit` of 1 to `MAX_PAGE_SIZE`; locks (`lock_users`, `lock_admins`) take rows in ascending id order, with an optional `NOWAIT`.
  8. `UserRead` has no hash field and forbids extra fields. The repositories accept only an Argon2id hash string and only a 64-character lower-case hex token digest.
- **Status (2026-12-23):** implemented and **squash-merged to `main` as `7e8039f` (PR #7)** (migration revision `0002`); GitHub Actions: pull_request run 51304294747 and push run 51306942728 (`main` @ `7e8039f`) both passed all four jobs (`audit` is advisory); sandbox results in `PROJECT_STATUS.md`. **Deviations to review:** an overlong `user_agent` is truncated, not rejected; rotation also requires the token to be unexpired; the new `replaced_by` index; `tests/conftest.py` gained `migrated_engine` and `db_session` fixtures. **Migration `0002` was applied and verified on the user's Ubuntu deployment (user-confirmed, after the merge).** **Unverified:** deployment of later code, HTTPS, the real `.env`. **Still open (BC-T7 hard prerequisites, not implemented):** F3 (dummy-verify warm-up and timing) and F5 (Argon2 concurrency and resource limits). **Residual risk:** case folding differs between Python `lower()` (write) and PostgreSQL `lower()` (compare) for some non-ASCII characters, so BC-T9 should restrict the username character set.

### BC-T5 — Audit and system-event services (P0)
- **Depends on:** BC-T4.
- **Create:** `app/services/audit.py`, `app/services/system_events.py`, `app/repositories/audit_logs.py`, `app/repositories/system_events.py`.
- **Behaviour:** `AuditService.record(actor, action, outcome, resource_type?, resource_id?, details?)` writes in its **own** short transaction so failures and denials persist (F12); details are whitelisted, size-capped (4 KiB) and scrubbed of keys named `password|token|secret|authorization`; action names are constants (`auth.login`, `auth.refresh`, `user.create`, `alert.status_change`, `alerts.export`, …).
- **Security:** audit writes never raise into the request path for non-critical outcomes (logged instead), but a failed write for security events is logged at ERROR.
- **Tests:** row written on success/failure/denied; survives a rolled-back business transaction; secret-looking keys scrubbed; oversize details truncated.
- **Acceptance:** tests pass on PostgreSQL.
- **Approved implementation details (user, 2026-12-23/24):**
  1. `AuditService.record(...)` writes through a **new Session from the session factory** (own connection and transaction, default `get_sessionmaker()`), commits only that transaction, and never uses the caller's Session. Rows survive a rollback of the business transaction (integration-tested with a fresh Session, `pg_backend_pid` and Session identity).
  2. `record` returns `True` only if committed and **never raises** `Exception` (so it cannot mask the business exception when called from an `except` block); `BaseException` propagates. Unknown action/outcome returns `False` with an ERROR log.
  3. A failed write is logged at **ERROR for security events** (DENIED outcome, `auth.*`, `user.*`, unknown action) and WARNING otherwise, with only `audit_action`, `audit_outcome`, `error_type` and `sqlstate`; never the exception text, traceback or details (SQLAlchemy embeds bound parameters).
  4. The audit transaction sets `lock_timeout` (2 s) and `statement_timeout` (5 s) so it cannot wait on a lock held by the caller's own transaction (FK `FOR KEY SHARE` on the actor row); on timeout it returns `False`.
  5. `sanitize_details`: recursive over dicts, lists, tuples, sets; key matching is by normalised substring (`password`, `passwd`, `token`, `secret`, `authorization`, `credential`, `apikey`, `privatekey`, `cookie`), so some harmless keys (e.g. `token_count`) are redacted too; Bearer/Basic/JWT/Argon2-looking string values are redacted under any key; only JSON-safe values survive (objects become `<TypeName>`, never `repr`).
  6. **4 KiB limit:** canonical JSON (sorted keys, compact, UTF-8) is at most 4096 bytes. Truncation is deterministic and **always yields valid JSON** (strings shortened to 256 characters first, then whole top-level keys dropped in sorted order and named in `_dropped_keys`/`_dropped_count`; `_truncated: true` and `_original_bytes` added; caller-supplied marker keys are removed). Individual strings are capped at 2048 characters with a trailing `…`; key names at 64 characters.
  6a. **Review fix (PR #9):** key names are scrubbed too: a key containing a Bearer/Basic credential, JWT-like string or Argon2-looking hash (checked before the 64-character cap) is replaced by `[REDACTED_KEY]`; keys that sanitise to the same name get stable `#2`, `#3` suffixes. Collision order (`_safe_mapping`) is: (1) sanitised key name, (2) `str(key)`, (3) key type name (`type.__qualname__`), (4) canonical JSON of the already-sanitised value. `repr()` is never used as a tie-breaker (it can hold secrets and be unstable); this makes collision handling independent of mapping insertion order, including distinct keys with identical string forms such as `1` and `"1"` (entries that still tie have identical names and values, so their order cannot affect the output). `_dropped_keys` only ever names sanitised keys. The same patterns are matched anywhere in string values. `SystemEventService` redacts the `component` and `message` (each span becomes `[REDACTED]`, before capping) before logging or persisting.
  7. Repositories (`AuditLogRepository`, `SystemEventRepository`) only add and flush.
  8. `SystemEventService` (separately specified): own independent transaction, never raises, returns bool, mirrors each event to the standard logger first (component and message, not details), persist failures logged at ERROR for error/critical and WARNING otherwise; callers wanting in-transaction events use the repository directly.
- **Status (2026-12-26):** implemented and **squash-merged to `main` as `1606a43` (PR #9, 2026-12-25)**; push CI run 51798350397 on `main` passed all four jobs. Sandbox results in `PROJECT_STATUS.md`. **Deviations to review:** "whitelisted details" is implemented as a whitelist of JSON-safe value types plus key scrubbing (per-action key allow-lists belong to BC-T7/T9/T11/T12, which define each payload); the shared helpers live in `audit.py` and `system_events.py` imports them; the `AuditAction` set has seven values; the lock/statement timeouts are a design addition; a `services` → `app.api` import-boundary rule and test were added. **GitHub Actions:** the pull_request run 51759451813 passed all four jobs (frontend, backend, audit, compose-smoke) on code commit `f4640a8`, and the CI run 51760107391 on the following documentation commit also passed all four jobs (`audit` is advisory). **Unverified:** Docker image builds and production image verification, deployment of BC-T5 code, HTTPS, real `.env`. (Migration `0002` on the Ubuntu database: applied and verified, user-confirmed.)

### BC-T6 — Authentication dependency and RBAC (P0)
- **Depends on:** BC-T3, BC-T4, BC-T5.
- **Create:** `app/security/permissions.py`, `app/api/auth_deps.py` (`get_current_user`, `require_permission(...)`, `public` marker).
- **Behaviour:** parse `Authorization: Bearer`; decode token; **load the user from the DB** and require `is_active`; build a `CurrentUser(id, username, role, permissions)`; `must_change_password` users get 403 `password_change_required` on everything except `/auth/me`, `/auth/change-password`, `/auth/logout`; missing/invalid token → 401 with `WWW-Authenticate: Bearer`; missing permission → 403 and an audit row (`outcome=denied`).
- **Security:** deactivation or role change takes effect on the next request (F11); error text never says whether the user exists.
- **Tests:** token → user mapping, deactivated user rejected, demoted user loses permission immediately, the permission matrix as a unit test; **route-table test**: introspect `app.routes` and fail if any route outside the public allow-list lacks an auth dependency.
- **Acceptance:** all tests pass; adding an unprotected route in a scratch test makes the route-table test fail (demonstrated).
- **Implementation notes (BC-T6, merged via PR #10; user-approved design):**
  1. `app/security/permissions.py`: `Permission` StrEnum (`dashboard:read`, `alerts:read`, `alerts:write`, `data:export`, `users:manage`, `system:admin`), an immutable role map (admin has an explicit set, no wildcard), `permissions_for_role` (unknown role: none) and the frozen `CurrentUser`.
  2. `app/services/current_user.py`: `CurrentUserService(session_factory=None).load(user_id)` reads the user and role through `UserRepository.get_by_id` in its **own short-lived Session** (always closed) and never touches the request Session; so only committed data is visible to authentication. This replaces the first proposal (a `rollback()` on the shared Session), which could undo another dependency's pending work. Deviation from the sketched signature: the constructor takes a session *factory*, not a Session.
  3. `app/api/auth_deps.py`: `get_current_user` (strict, adds the `password_change_required` gate), `get_current_user_allow_password_change` (same authentication, skips only that gate), `require_permission(permission, audit_action=None)` (`audit_action` must be an `AuditAction` member), `get_audit_service`, `PUBLIC`. The secret key comes from `app.state.settings`. Every authentication failure is one identical 401 (`WWW-Authenticate: Bearer`); a database failure is 503; `locked_until` is not checked on token use (lockout is BC-T7 login policy).
  4. Audit: a denied permission writes `authz.denied` (new `AuditAction`) or the route's `AuditAction`, outcome `denied`, details only `required_permission`, `role`, `method` and the route template. 401s and the password-change 403 are not audited. Declare `require_permission` before any dependency that opens the request Session's transaction (router-level and decorator-level dependencies run first, and `get_db` connects lazily), otherwise a denied request would hold two pool connections. Flood control for denied-audit rows is deferred to BC-T15.
  5. Routers (`app/api/v1/router.py`): `public_router` (health, readiness; `openapi_extra=PUBLIC`), `protected_router` (`get_current_user`) and `self_service_router` (lenient variant), secure by default. No login, refresh, logout, change-password or `/auth/me` route exists yet (BC-T7).
  6. Route-table test: **the first sketch "introspect `app.routes`" does not work** on the installed FastAPI (0.168: `app.routes` holds an opaque included-router object). The approved layers are: (1) every OpenAPI operation is protected (`security`) xor marked `x-ns-public`, public marks must be on an independent literal allow-list; (2) real unauthenticated requests get 401 + `WWW-Authenticate: Bearer` on every protected operation, and a must-change-password user is blocked everywhere except the self-service operations; (3) the framework's plain docs routes (`/api/v1/openapi.json`, `/api/v1/docs`, `/docs/oauth2-redirect`, dev only) are accounted for and an AST scan of `backend/app` rejects `include_in_schema=False`, WebSocket registration and `mount(...)`, because such routes can hide inside included routers. `HEAD` and `OPTIONS` are covered by tests (no HEAD handler is registered; a CORS preflight is answered by the CORS middleware without data).
- **Status (2026-12-26):** implemented and **squash-merged to `main` as `a60695ed39c07738f8905f37b442bc93fec0d9b4` (PR #10, 2026-12-26)**; GitHub Actions: pull_request runs 51926862875 (head `6b1e61b`) and 51927799569 (final head `5851d17`) and push run 51929930014 on `main` passed all four jobs (`audit` is advisory). The Ubuntu repository checkout was synchronized to the commit (user-reported, a `git` sync only); **BC-T6 is not deployed** (no deployment authorized or performed), and a merge with green CI is not deployment verification. **Known limitations:** only committed data is visible to authentication; `require_permission` must precede dependencies that open the request transaction; denied-audit flood control is deferred to BC-T15; route-table tests use probe routes. BC-T5 is merged (PR #9, `1606a43`) and migration `0002` was applied and verified on the Ubuntu deployment (**user-confirmed**). Passing tests do not deploy BC-T6. **Unverified/open:** HTTPS (no public authentication may be enabled over plain HTTP, D-024), F3 and F5 (hard BC-T7 prerequisites), Docker image builds, the real `.env`, production images.

### BC-T7 — Auth endpoints (P0)
- **Depends on:** BC-T2, BC-T5, BC-T6.
- **F3/F5 implementation (2026-12-27, squash-merged to `main` as `17cb7c7` (PR #12, 2026-12-28); BC-T7 not started):** `app/security/capacity.py` (process-wide `Argon2Limiter`, `Argon2CapacityError`), locked dummy-hash state and `warm_up_dummy_verification()` in `passwords.py` called from the lifespan, `*_async` wrappers, a 503 + `Retry-After` handler in `core/errors.py`, settings `ARGON2_MAX_CONCURRENCY` (2), `ARGON2_MAX_WAITING` (8), `ARGON2_ACQUIRE_TIMEOUT_SECONDS` (2), and backend `mem_limit`/`memswap_limit` (`BACKEND_MEM_LIMIT`, default 768m, an unmeasured estimate). **BC-T7 must:** call `dummy_verify`/`dummy_verify_async` once for every unverifiable user (unknown, inactive, locked); route all hashing and verification through `app.security.passwords`; let `Argon2CapacityError` reach the registered handler so every account gets the same 503; keep `AUTH_RATE_LIMIT` (429) in front; and treat invalid or oversized passwords uniformly before the lookup. Login rate limiting is **not** complete until then. Stored-hash cost guard: `verify_password` rejects (False, before any permit) encoded hashes that are not Argon2id v19 or whose m/t/p exceed the current profile (65536 KiB, 3, 4); weaker hashes still verify. Tests: 677 passed with PostgreSQL, 519 passed and 158 skipped without. **Unverified:** container memory enforcement, load testing, deployment, HTTPS. F3 and F5 are implemented but not integrated, so BC-T7 stays blocked on load testing before login is enabled.
- **Hard prerequisites carried from the BC-T3 security review (F5, F3; the primitives are merged as `17cb7c7`, but BC-T7 has not integrated them and login rate limiting and load testing are still open):** bounded and configurable Argon2 concurrency with 503 + `Retry-After` on overload, a Docker memory limit, login rate limiting, load testing before login is enabled, dummy-hash warm-up, and uniform handling of invalid or oversized passwords before the user lookup. Details in the BC-T3 section.
- **Create:** `app/api/v1/auth.py`, `app/services/auth.py`, `app/schemas/auth.py`.
- **Modify:** `app/api/v1/router.py`.
- **Behaviour:**
  - `POST /auth/login` `{username, password}` → `200 {access_token, token_type:"bearer", expires_in, user}` and sets cookie `ns_refresh` (`HttpOnly`, `SameSite=Strict`, `Secure` per `COOKIE_SECURE` (default false; a startup WARNING is logged when `ENVIRONMENT=production` and it is false), `Path=/api/v1/auth`, `Max-Age=REFRESH_TOKEN_DAYS`). Same generic `401` for unknown user, wrong password, inactive and locked accounts; unknown users still pay one dummy Argon2 verification. After `LOGIN_MAX_FAILURES` consecutive failures the account locks for `LOGIN_LOCK_MINUTES`; success resets the counter and rehashes if parameters changed. IP rate limit `AUTH_RATE_LIMIT` (429 problem+json).
  - `POST /auth/refresh`: requires header `X-Requested-With: netsentinel` and, when an `Origin` header is present, an origin in the CORS allow-list (CSRF guard); rotates the token; presenting an already-rotated or revoked token **revokes the whole family** and is audited as reuse (`401`).
  - `POST /auth/logout`: revokes the family, clears the cookie, idempotent `204`.
  - `GET /auth/me`: user + permission list.
  - `POST /auth/change-password`: needs current password, policy-checked, revokes all the user's refresh tokens, clears `must_change_password`, `204`.
- **Security:** no user enumeration (response and timing); no credentials in logs; cookie scoped to the auth path; every event audited.
- **Tests:** login success/each failure path returns identical body; lockout after N failures then recovery after the lock expires (time controlled by injecting the clock); counter reset; rate-limit 429; refresh rotates, old token rejected, **reuse revokes family**; CSRF header and bad Origin rejected; logout idempotent; change-password revokes sessions; cookie attributes asserted; log-scrubbing test; OpenAPI lists the routes.
- **Acceptance:** full auth suite passes on PostgreSQL; manual `curl` login/refresh/logout against the running dev server succeeds.

### BC-T8 — Bootstrap administrator command (P0)
- **Depends on:** BC-T4, BC-T5.
- **Create:** `app/cli.py` (`python -m app.cli create-admin --username U --email E`).
- **Behaviour:** reads the password from a hidden prompt, or from stdin with `--password-stdin` (never from an argument or environment variable, to keep it out of shell history and process lists); applies the password policy; refuses an existing username/e-mail; writes an audit row `user.bootstrap_admin`. Documented as `docker compose run --rm backend python -m app.cli create-admin …`.
- **Tests:** creates an admin with Argon2id hash; weak password refused; duplicate refused; audit row present; no password in output.
- **Acceptance:** tests pass; **UNVERIFIED until you run it in Compose** (verification step to be added to `docs/deployment/verification.md`).

### BC-T9 — User management API (P0)
- **Depends on:** BC-T6, BC-T7.
- **Create:** `app/api/v1/users.py`, `app/services/users.py`.
- **Behaviour:** `GET /users` (pagination; filters `role`, `is_active`, `q` on username/e-mail); `POST /users` (admin sets username, e-mail, role, initial password → `must_change_password=true`); `GET /users/{id}`; `PATCH /users/{id}` (`email`, `role`, no password field); `POST /users/{id}/deactivate|activate`; `POST /users/{id}/reset-password` (sets a new temporary password, `must_change_password=true`, revokes all sessions). Username `^[a-z0-9._-]{3,32}$` stored lowercase; e-mail stored lowercase.
- **Security:** `users:manage` only; **cannot remove, demote or deactivate the last active admin** (checked under a row lock to be race-safe); no endpoint ever returns `password_hash`; mass-assignment blocked by `extra="forbid"`; responses never expose lock counters beyond `locked_until`; every action audited.
- **Tests:** CRUD; duplicate username/e-mail (case-insensitive) → 409; last-admin rule incl. a concurrent-request test; role-matrix (viewer/analyst get 403); reset-password revokes sessions and forces change; hash never in any response; validation failures → 422.
- **Acceptance:** tests pass; route-table test still green.

### BC-T10 — Alerts schema: migration 0003, models, repository, service core (P0)
- **Depends on:** BC-T4.
- **Create:** `alembic/versions/…_0003_alerts.py`, `app/models/alerts.py`, `app/repositories/alerts.py`, `app/services/alerts.py`, `app/schemas/alerts.py`.
- **Tables:**
  - `security_alerts`: `id uuid`, `detected_at timestamptz`, `severity`, generated `severity_rank smallint`, `status`, `detection_method` (`rule|ml_classifier|ml_anomaly`), `rule_id`, `attack_category`, `confidence numeric(5,4)` (0–1), `anomaly_score double`, `occurrence_count int ≥ 1`, `title`, `summary`, `evidence jsonb` (≤ 16 KiB), `src_ip/dst_ip inet`, `src_port/dst_port int`, `protocol smallint`, `data_origin` (`ingested|demo`, default `ingested`), `acknowledged_by/at`, `assigned_to`, `created_at/updated_at`, and **un-constrained link columns** `flow_id bigint`, `ingestion_job_id uuid`, `model_version_id uuid` (FKs are added by the migrations that create those tables; D-025).
  - `alert_activity`: `id bigint`, `alert_id` (FK, `CASCADE`), `actor_id` (FK, `SET NULL`), `action`, `from_status`, `to_status`, `comment`, `created_at`.
  - Checks: severity/status/method/origin enums; `confidence BETWEEN 0 AND 1`; ports 0–65535; `rule_id IS NOT NULL OR model_version_id IS NOT NULL`.
  - Indexes: `(status, severity_rank DESC, detected_at DESC)`, `(detected_at DESC)`, `(attack_category)`, `(src_ip, detected_at)`, `(dst_ip, detected_at)`, `(detection_method)`, partial index on active statuses, `(alert_id, created_at)` on activity.
- **Service core:** `AlertService.record_detection(...)` (the entry point the future detection engine will call): validates severity/confidence, dedups on (src, dst, category, method) within a window by incrementing `occurrence_count` on the open alert, writes an activity row. **Severity is passed in by the caller**; the severity-policy loader (D-008) belongs to the detection phase and is not built here; **confidence is never used to derive severity.**
- **Security:** `evidence` size cap; parameterised queries only; no raw SQL string building.
- **Tests (PostgreSQL):** up/down/up, drift, constraint violations (bad severity, confidence 1.2, bad port), `severity_rank` ordering correct, dedup increments instead of duplicating, closed alerts are not deduped into, `ON DELETE` behaviours.
- **Acceptance:** migration reversible; drift clean; tests pass. **No alert API yet; nothing creates alerts outside tests.**

### BC-T11 — Alerts API: list, filter, search, detail, status (P0)
- **Depends on:** BC-T6, BC-T10.
- **Create:** `app/api/v1/alerts.py`.
- **Endpoints and behaviour:**
  - `GET /alerts`: filters `severity[]`, `status[]`, `category[]`, `method[]`, `src_ip`/`dst_ip` (address or CIDR via `<<=`), `from`/`to` (UTC, `from ≤ to`), `data_origin`, `assigned_to`, `q` (IP or title, LIKE-escaped, max 100 chars); `sort` from `detected_at|severity|status|attack_category|occurrence_count` with `-` prefix (severity sorts by `severity_rank`); pagination (BC-T2); unknown params → 422.
  - `GET /alerts/{id}`: alert + evidence + activity timeline.
  - `POST /alerts/{id}/acknowledge`: `new → acknowledged`, sets `acknowledged_by/at`; non-new → 409.
  - `PATCH /alerts/{id}/status` `{status, comment?, expected_status?}`: transitions enforced server-side (proposed table below), row-locked, `expected_status` mismatch → 409, every change writes `alert_activity` + audit.
  - `POST /alerts/{id}/comments` `{comment ≤ 2000}`; `GET /alerts/stats` counts by status/severity for the current filters.
- **Proposed transition table** (to confirm at task start): `new → acknowledged|investigating|resolved|false_positive`; `acknowledged → investigating|resolved|false_positive`; `investigating → resolved|false_positive`; `resolved|false_positive → investigating` (reopen, comment required).
- **Security:** `alerts:read` for GET (all roles), `alerts:write` for mutations (viewer → 403, audited); comments stored and returned as plain text (never HTML); invalid UUID → 422, unknown → 404 (no existence leak across permissions because alerts are not owner-scoped).
- **Tests:** each filter alone and combined; CIDR; LIKE-wildcard injection (`%`, `_`, `\`) matches literally; SQL-injection strings in `q`/`sort` harmless; pagination bounds and `total`; severity sort order; every legal and illegal transition; concurrent status changes (one wins, other 409); role matrix for each route; activity/audit rows written.
- **Acceptance:** tests pass; route-table test green; OpenAPI shows the routes.

### BC-T12 — Alert export, **Admin and Analyst only** (P0)
- **Depends on:** BC-T11.
- **Modify:** `app/api/v1/alerts.py`; **Create:** `app/services/export.py`.
- **Behaviour:** `GET /alerts/export?format=csv|json&<same filters as list>`; streamed with a server-side cursor in batches; if matches exceed `EXPORT_MAX_ROWS` → `422` "narrow your filters" (no silent truncation); fixed `Content-Disposition` filename `alerts-<UTCtimestamp>.csv|json`; moderate per-user rate limit.
- **Security:** requires `data:export`; **viewer → 403, audited as `alerts.export` / `denied`**; successful export audited with filter summary and row count; CSV injection defence: text cells beginning with `= + - @ TAB CR` are prefixed with `'`; JSON uses a real JSON encoder; no `password`/internal fields in the column set (explicit column whitelist).
- **Tests:** admin and analyst get 200 with correct bytes and headers; **viewer gets 403 and a `denied` audit row**; unauthenticated 401; row cap → 422; CSV round-trips through `csv.reader`; injection payloads (`=cmd|…`, `@SUM(…)`) neutralised; JSON parses; export respects filters; streaming does not load all rows in memory (batch-size test).
- **Acceptance:** all pass; this is the explicit verification of the user's permission rule.

### BC-T13 — Dashboard and system endpoints (P1)
- **Depends on:** BC-T11, BC-T5.
- **Create:** `app/api/v1/dashboard.py`, extend `app/api/v1/system.py`, `app/services/dashboard.py`, `app/schemas/dashboard.py`.
- **Dashboard (`dashboard:read`, all roles):** `GET /dashboard/summary?from&to` (alert totals, active alerts, counts by status, `flows_total`/`flows_flagged`/`active_model` **returned as `null`** with `"available": {"flows": false, "models": false}`), `/alerts-by-severity`, `/attack-categories`, `/alert-timeseries?bucket=hour|day` (≤ 1000 points, default last 24 h/30 d), `/detection-activity` (per bucket by method), `/recent-events?limit≤50` (latest alerts + system events). Every response carries `data_origin: none|ingested|demo|mixed` computed from the rows.
- **System:** `GET /system/info` (any authenticated; version, environment, migration revision, live-capture flag; no secrets), `GET /system/stats` (admin: users by role, alerts total/open, audit/system-event row counts, uptime), `GET /system/events` and `GET /system/audit-logs` (admin; paginated, filterable by level/component/action/actor/outcome/time).
- **Startup event:** the app writes one `system_events` row on startup (best effort; tolerated if the DB is down).
- **Security:** audit-log responses omit nothing sensitive that was not stored; admin-only; range parameters validated and bounded.
- **Tests:** aggregates correct on a seeded test DB (counts verified against hand-computed values), empty database returns `data_origin="none"` with zeros and `null`s for unavailable fields, bucket limits, role matrix, admin-only checks.
- **Acceptance:** tests pass; no endpoint returns invented values.

### BC-T14 — Labelled demo-data seeder (P2, optional)
- **Depends on:** BC-T10.
- **Create:** `scripts/seed_demo_alerts.py`.
- **Behaviour:** admin-run only; inserts a small number of alerts with `data_origin="demo"` and `rule_id="demo.seed"` so the future dashboard can be looked at; refuses when `ENVIRONMENT=production`; idempotent; `--remove` deletes exactly the demo rows.
- **Why optional:** nothing produces real alerts until the detection phase; demo rows are always labelled and never counted as results.
- **Tests:** refuses in production; rows labelled; `--remove` leaves ingested rows untouched; dashboard reports `data_origin="demo"`/`"mixed"` correctly.
- **Acceptance:** tests pass.

### BC-T15 — Hardening, documentation, regression (P0)
- **Depends on:** all above.
- **Create/modify:** `docs/security/backend-auth.md` (threat model, assumptions, limitations), `docs/api/openapi.json` (generated by script, plus a test that it is current), update `docs/architecture/04-api-contracts.md` and `03-database-design.md` for amendments, `docs/deployment/verification.md` (bootstrap-admin and login steps for you to run), `CHANGELOG.md`, `README.md`, `Dockerfile` CMD (`--proxy-headers` and trusted-proxy allow-list, D-028).
- **Checks:** full `make check`; `pip-audit`; heuristic secret scan; a log-scrubbing test; CORS test with credentials; negative tests for token misuse; a documented list of limitations (in-memory limiter is per process; no MFA; access tokens live until expiry after logout).
- **Acceptance:** CI green on GitHub; every doc command executed at least once; remaining unverified items listed explicitly.

---

## 5. Migration sequence

| Revision | Content | Reversible | Verified by |
|---|---|---|---|
| `0001` (exists, verified) | roles (seeded), users, refresh_tokens, audit_logs, system_events, app_settings | yes | CI + local |
| `0002` (BC-T4) | `users.must_change_password`, unique `lower(username)`, `refresh_tokens.replaced_by` (self-FK, `ON DELETE SET NULL`, indexed), `refresh_tokens.user_agent` (1024-character CHECK) | yes | up/down/up + drift |
| `0003` (BC-T10) | `security_alerts`, `alert_activity`, indexes, checks | yes | up/down/up + drift + constraint tests |

Later migrations (flows, ingestion jobs, model versions) will add the FK constraints deferred in D-025. Production
rollout order: back up the database (guide in `docs/deployment/verification.md` §7), run the `migrate` service, start the backend.

## 6. Test plan summary

| Layer | New test files (planned) | Needs PostgreSQL |
|---|---|---|
| Config/primitives | `test_config.py` (extend), `test_passwords.py`, `test_tokens.py`, `test_password_policy.py` | no |
| API plumbing | `test_pagination.py`, `test_strict_query.py`, `test_body_limit.py`, `test_ratelimit.py` | no |
| Data layer | `test_users_repo.py`, `test_refresh_tokens_repo.py`, `test_alerts_repo.py`, migration tests | yes |
| Services/API | `test_auth_api.py`, `test_rbac_matrix.py`, `test_route_table_protected.py`, `test_users_api.py`, `test_alerts_api.py`, `test_alerts_export.py`, `test_dashboard_api.py`, `test_system_api.py`, `test_audit_service.py`, `test_cli.py` | yes |
| Cross-cutting | `test_log_scrubbing.py`, `test_import_boundaries.py` (existing, must stay green) | partly |

Rules: DB tests are skipped (never counted as passed) when `TEST_DATABASE_URL` is unset; CI fails if DB tests are
skipped; time-dependent behaviour (lockout, token expiry) uses an injectable clock, not `sleep`.

## 7. Risks

| Risk | Mitigation |
|---|---|
| Per-IP rate limit self-throttles all users behind nginx (F9) | trusted-proxy handling (D-028) and a test; verify on your server |
| `Secure` refresh cookie breaks session refresh over plain HTTP (F10) | default `false`; HTTPS must be verified before enabling; documented; production warning while false |
| Over plain HTTP, passwords, tokens and cookies are unencrypted on the wire | accepted only on a trusted network/VPN until HTTPS is verified; documented in BC-T1 doc and BC-T15 security doc |
| Concurrent refresh calls (SPA double-fire) trip reuse detection | strict behaviour kept; frontend must single-flight refresh; revisit with a short grace window only if it proves a problem |
| In-memory limiter resets on restart and is per-process | single uvicorn worker (current); documented limitation |
| Alert FKs added later may fail on rows with dangling link ids | link columns are written only by the detection engine, which will create the referenced rows first; the FK migration includes a pre-check |
| Scope creep into detection/ML | no severity-policy loader, no flow tables, no ingestion in this phase |

## 8. Verified, unverified, blocked

| State | Items |
|---|---|
| **Verified** | everything in §1.1 |
| **User-reported, not independently seen** | local Docker deployment and "healthy" results; the per-step results of `docs/deployment/verification.md` §4–7 (persistence, failure behaviour, production profile, backup/restore) were not provided |
| **Unverified** | `pre-commit` hooks never executed; **any HTTPS deployment** (the Ubuntu HTTP deployment on port 8080 is user-reported 2026-12-19 and not independently verified); proxy-header behaviour on your server (D-028 pending) and the BC-T15 Uvicorn `--proxy-headers` design (unresolved) |
| **Blocked** | nothing; the LICENSE decision was made (placeholder) and applied on `main` (`b049fcf`); BC-T3 was merged as `97ff061` |
| **Implemented, merged** | BC-T1 (PR #1, `b049fcf`; CI success); BC-T2 (PR #3, `3f6a8ac`; CI success); BC-T3 (PR #5, `97ff061`; CI success); BC-T4 (PR #7, `7e8039f`; CI success); BC-T5 (PR #9, `1606a43`; CI success); BC-T6 (PR #10, `a60695e`; CI success; not deployed) |
| **Not started** | BC-T7…BC-T15 |
