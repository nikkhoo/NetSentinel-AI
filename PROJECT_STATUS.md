# PROJECT_STATUS

Last updated: **2026-12-29** (PR #12 merged; `main` is now `d4933ae`, PR #14) · GitHub `main` @ `d4933aefbbf8b4f41ac87130370e108c0e4e41f1` (PR #14, CI fix for dependency drift: HEAD auth test and minimatch lockfile; it contains PR #12 `17cb7c7`); before it, `17cb7c7b3d743ceec90ccf1be04b74e8bb7032a6` (PR #12, F3/F5 prerequisites, squash-merged 2026-12-28; push CI run 52264909698 completed with success; before it, `da688c97b90c8499832220067f86dcbfa0083a02` was PR #11, docs sync after BC-T6, and `a60695e` was PR #10, BC-T6, squash-merged 2026-12-26; push CI run 51929930014 success; earlier: PR #9 BC-T5 `1606a43`, squash-merged 2026-12-25, push CI run 51798350397 success; PR #8 docs sync `221d876`; PR #7 BC-T4 `7e8039f`, squash-merged 2026-12-23, push CI run 51306942728 success; PR #6 docs sync `d9240b4`; BC-T3 PR #5 `97ff061`, push CI run 51029447481 success; PR #4 `872d4f6`, PR #3 BC-T2 `3f6a8ac` with push CI run 50658930965 success, PR #1 `b049fcf`, PR #2 `09e5a2e`). Earlier audit of `main` @ `c9b7128` (2026-12-19)

## Current phase

- **Phase 2 — Project Foundation: 11 of 12 tasks verified; T11 open** (the `LICENSE` conflict is fixed on `main` since `b049fcf`; T11 stays open only because the README dev-override Compose command was not individually confirmed).
- **Phase 3 (Backend Core, "BC"): BC-T1 implemented and merged to `main` via PR #1 (`b049fcf`); BC-T2 implemented and merged to `main` via PR #3 (`3f6a8ac`, CI success); BC-T3 implemented and merged to `main` via PR #5 (`97ff061`; pull_request CI run 50833562857 and push CI run 51029447481 success); BC-T4 implemented and merged to `main` via PR #7 (squash commit `7e8039fe2a4f5f5d3e4fbb91e2f817f57e62809a`, 2026-12-23; pull_request CI run 51304294747 and push CI run 51306942728 success); BC-T5 implemented and merged to `main` via PR #9 (squash commit `1606a43b89abf9f8dc6bb585f4386e88a3600e5b`, 2026-12-25; pull_request CI runs 51759451813 (code head `f4640a8`) and 51760692852 (final head `aaf0c6c`) and push CI run 51798350397 success); BC-T6 implemented and merged to `main` via PR #10 (squash commit `a60695ed39c07738f8905f37b442bc93fec0d9b4`, 2026-12-26; pull_request CI runs 51926862875 (code head `6b1e61b`) and 51927799569 (final head `5851d17`) and push CI run 51929930014 success); BC-T6 is **not deployed**; BC-T7…T15 are NOT STARTED.** Specification: `docs/roadmap/phase3-backend-core-plan.md`. The order change (backend before the ML pipeline) is **D-023, Accepted** by the user on 2026-12-19.
- The ML pipeline (original Phase 3, now "Phase 3-ML") has not started and is deferred.

## F3/F5 security prerequisites (implemented 2026-12-27; PR #12 squash-merged to `main` as `17cb7c7` on 2026-12-28)

**F3 (dummy-verify warm-up) and F5 (Argon2 concurrency and overload protection) are implemented as reusable primitives.** No login, refresh or logout endpoint exists, so **login rate limiting and unknown-user timing equalisation are NOT complete until BC-T7 wires them into a protected login route.** BC-T7 is **not started**.

- **F3:** the dummy hash is generated and one real mismatching Argon2 verification is spent during application startup (lifespan, in a worker thread, before requests are accepted), never at import time. State is a lock-protected module value, so concurrent warm-up creates exactly one hash and one verification. It is once per process, not per lifespan (repeated lifespans in one process, such as the test client, reuse it). A warm-up failure logs only the exception class and aborts startup; the state stays not-ready and nothing is silently disabled. `dummy_verify()` keeps its API and generates lazily under the lock if warm-up did not run, so the control is never skipped. Internal change: `_dummy_hash` (`functools.cache`) was replaced by a locked state object, and two existing tests were updated to use `reset_dummy_verification()` with unchanged behavioural assertions.
- **F5:** `app/security/capacity.py` holds one process-wide limiter (a threading semaphore used only in worker threads, so the event loop is never blocked). Hashing, verification and the dummy verification share it; early rejections (oversize, invalid characters, non-Argon2 prefix) take no permit. Waiting is bounded in count and time; overflow raises `Argon2CapacityError`, mapped at the HTTP boundary (`core/errors.py`) to **503 problem+json with `Retry-After`** and a generic body. Permits are released on success, mismatch, every exception and cancellation (the worker thread finishes and releases). `*_async` wrappers run the work in the thread pool. The Argon2 profile (m=65536 KiB, t=3, p=4) and the password policy are unchanged; the in-memory rate limiter is untouched.
- **Stored-hash cost guard (Codex P2 on PR #12):** `verify_password` parses the encoded hash with argon2-cffi's `extract_parameters` and, before any permit or Argon2 work, requires Argon2id, version 19, and costs at or below the current profile (m <= 65536 KiB, t <= 3, p <= 4, with m >= 8p, t >= 1, p >= 1, salt 8-64 bytes, output 4-128 bytes). Weaker legacy hashes still verify (`needs_rehash` flags them); malformed or costlier hashes return False with a content-free warning, so a corrupted stored hash cannot make one verification arbitrarily expensive. Raising the hashing profile requires raising these ceilings.
- **Config (defaults and rationale):** `ARGON2_MAX_CONCURRENCY=2` (each operation reserves 64 MiB, so about 128 MiB peak for Argon2), `ARGON2_MAX_WAITING=8`, `ARGON2_ACQUIRE_TIMEOUT_SECONDS=2` (Retry-After is its ceiling, at least 1). Compose: backend `mem_limit` and `memswap_limit` `${BACKEND_MEM_LIMIT:-768m}` in the base file (shared by dev and prod). Operators size memory as Python baseline + 64 MiB x concurrency + margin; **the 768m default is a conservative estimate, not measured.**
- **BC-T7 integration contract:** (1) known-but-unverifiable users (unknown, inactive, locked) must call `dummy_verify()` / `dummy_verify_async()` exactly once; (2) every Argon2 call goes through `app.security.passwords` so it shares the limiter; (3) `Argon2CapacityError` must propagate to the registered handler so known and unknown accounts get the identical 503 + `Retry-After`; (4) keep the IP rate limit (`AUTH_RATE_LIMIT`, 429) in front; (5) reject invalid or oversized passwords uniformly before the user lookup.
- **Results (sandbox, before the PR):** 677 passed with PostgreSQL 16; 519 passed and 158 skipped without a database (skipped is not passed), after the stored-hash cost guard (the earlier run before it was 649/491+158); ruff, format, strict mypy and `pip-audit` clean; `docker compose config -q` valid for base, dev and prod; mutation checks (permit not released, verify unlimited, warm-up skipped, 503 mapping removed, limiter not shared, cost guard disabled) each made tests fail.
- **NOT verified:** container memory limit enforcement and OOM behaviour (no Docker daemon here), production or load testing of Argon2 under concurrency, deployment, HTTPS, the real `.env`, the Ubuntu server. F5 still asks for load testing before login is enabled.

## BC-T6 status (2026-12-26)

BC-T6 (authentication dependency and RBAC) is **implemented and squash-merged to `main`** as `a60695ed39c07738f8905f37b442bc93fec0d9b4` (PR #10, 2026-12-26). **GitHub verification:** the post-merge push CI run **51929930014** on `main` passed all four jobs (frontend, backend, audit, compose-smoke; `audit` is advisory). The Ubuntu repository checkout was synchronized to this commit (user-reported, a `git` sync only). **Not deployed:** no BC-T6 deployment has been authorized or performed, so a merge and green CI are **not** deployment verification. It adds no endpoint that issues tokens (no login or refresh), so no authentication is exposed. Sandbox results (before the merge): 615 passed with PostgreSQL 16; 457 passed and 158 skipped without a database (skipped is not passed); ruff, format, strict mypy and `pip-audit` clean; compose configs valid; eight mutation checks each made tests fail. Still true: HTTPS is **not verified** (no public authentication over plain HTTP); F3 and F5 primitives are implemented and merged to `main` (PR #12, `17cb7c7`; see the F3/F5 section), but BC-T7 has not integrated them; BC-T5 is merged (PR #9, `1606a43`) and migration `0002` was applied and verified on Ubuntu (user-confirmed); BC-T7 onward is not started. Known limitations are listed in the plan (BC-T6 notes): only committed data is visible to authentication; `require_permission` must be declared before dependencies that open the request transaction; denied-audit flood control is deferred to BC-T15; the route-table tests use probe routes because no real protected routes exist yet.

## Verified

| Item | Evidence |
|---|---|
| P2-T1…T6, T8, T10 | as recorded 2026-12-13; re-checked 2026-12-19 (before BC-T1; the suite is now 80 passed with PostgreSQL, see below): `pytest` **33 passed, 0 skipped** on the GitHub clone with a local PostgreSQL 16; `ruff check` and `ruff format --check` clean |
| P2-T7 Docker images and Compose | GitHub Actions run 49521776835 (2026-12-15): `docker compose up -d --build --wait` succeeded; I queried the job steps with `gh` on 2026-12-19 |
| P2-T9 CI | GitHub Actions runs 49297903372 (2026-12-14) and 49521776835 (2026-12-15) succeeded. Later runs also succeeded: 50535464390, 50621900555, 50633456160 (pull_request) and 50637349397 (push to `main` @ `b049fcf`); jobs frontend, backend (Python 3.12), audit, compose-smoke all success (`audit` is advisory). These run on GitHub-hosted runners with `.env.example` defaults; they do **not** verify the Ubuntu deployment, a real `.env`, or HTTPS |
| `/api/v1/system/ready` through nginx (CI runner only) | `curl` step in `compose-smoke` returned success on a GitHub-hosted runner, not on the user's server |
| P2-T7b Compose startup | **user-reported** (2026-12-19): the Docker Compose deployment on the Ubuntu server, served by nginx on port 8080 over **plain HTTP**, is user-reported (outputs not seen by me), plus the CI-runner evidence above |

## Unverified or only reported

- **User-reported, outputs not seen by me:** the local Docker deployment, healthy readiness, healthy migrations, "initial automated tests executed".
- **Not individually confirmed:** `docs/deployment/verification.md` §3.x–§7 (persistence across restart, behaviour with the DB stopped, production profile, backup/restore drill).
- `pre-commit` hooks have never been executed.
- The dev-override Compose command in the README (`-f docker-compose.dev.yml`) was not individually confirmed.
- Proxy-header / real-client-IP behaviour on your server (relevant to BC-T7/T15, D-028). BC-T2 implements the resolution logic and tests it in-process only.
- **Unresolved design (BC-T15):** how BC-T2's trusted-proxy client-IP resolution interacts with Uvicorn's `--proxy-headers`. Uvicorn defaults to proxy headers **on** (allow-list `127.0.0.1,::1` or `FORWARDED_ALLOW_IPS`) and rewrites the ASGI peer before BC-T2's trust check. Decision needed: a single trust boundary (disable Uvicorn's rewrite and let BC-T2 resolve, or let Uvicorn resolve with an allow-list identical to `TRUSTED_PROXY_CIDRS`). Not decided; Dockerfile and Compose are unchanged.

## BC-T5 results (2026-12-24/25, sandbox, recorded before the merge; squash-merged to `main` as `1606a43`, PR #9, 2026-12-25)

| Check | Result |
|---|---|
| `pytest backend/tests tests` with PostgreSQL 16 | **502 passed** (was 367) |
| Same without a database | 389 passed, 113 skipped (skipped is not passed) |
| `ruff check .`, `ruff format --check .` | clean |
| `mypy` strict (`backend/app ml/netsentinel_ml traffic/netsentinel_traffic tests`) | clean |
| `pip-audit -r backend/requirements/base.txt` | no known vulnerabilities |
| `docker compose config -q` base, dev, prod (dummy variables; no `.env` read) | valid |
| Mutation checks (no recursion, no size cap, no commit, `authorization` unscrubbed, exception text logged, key/message redaction off, old collision tie-break) | each made tests fail; restored afterwards |

GitHub Actions: the pull_request run **51759451813** on `f4640a8` passed all four jobs (frontend, backend, audit, compose-smoke; `audit` is advisory). PR #9 was **squash-merged to `main` as `1606a43`** (2026-12-25; push CI run 51798350397 on `main` passed all four jobs), so BC-T5 is checked in `ROADMAP.md`. Review fixes made before the merge: secrets in audit key names and system-event messages (`68211e4`) and insertion-order-independent key-collision ordering (`f4640a8`). Not verified: Docker image builds, Ubuntu production image imports, deployment of BC-T5 code, HTTPS, the real `.env`. (Migration `0002` was applied and verified on the user's Ubuntu deployment, user-confirmed; see the BC-T4 section.) No migration, dependency, route or authentication change. F3 and F5 remain hard BC-T7 prerequisites.

## BC-T4 results (2026-12-22/23, sandbox; squash-merged to `main` as `7e8039f`, PR #7)

| Check | Result |
|---|---|
| Migration | revision `0002` (down_revision `0001`): `users.must_change_password`, unique `lower(username)`, `refresh_tokens.replaced_by` (self-FK, `ON DELETE SET NULL`, indexed), `refresh_tokens.user_agent` with a 1024-character CHECK. It **aborts with an explicit error if usernames collide when lower-cased** and never merges or rewrites accounts |
| `pytest` with local PostgreSQL 16 | **367 passed, 0 skipped** (baseline 304 + 63 new: 7 migration, 29 users, 27 refresh tokens) |
| `pytest` without a database | 299 passed, **68 skipped** (skipped is not passed) |
| Concurrency | two-connection tests: a second rotation waits on the row lock and is reported REUSED; exactly 1 of 8 simultaneous rotations succeeds; two simultaneous revokes cannot both win. A mutation check (removing `revoked_at IS NULL`) made 4 tests fail, then the code was restored. **Atomicity fix (review of PR #7, 2026-12-23):** `rotate()` runs its claim, insert and link in one savepoint; 4 new failure-path tests (duplicate successor hash then commit, checked on the same and on a fresh session; failure at the link update; failure after the insert; retry after a failed attempt) failed on the code before the fix and pass after it, and a test confirms the NOT_FOUND, REUSED, EXPIRED and ROTATED results are unchanged |
| `ruff check`, `ruff format --check`, strict `mypy` (48 files) | clean |
| `pip-audit -r backend/requirements/base.txt` | no known vulnerabilities |
| `docker compose config -q` (base, dev, prod) | valid, with dummy environment values; `.env` not read |
| **GitHub Actions** | pull_request run 51304294747 (head `582b934`, draft PR #7): all four jobs passed. Push run 51306942728 on `main` @ `7e8039f` (the merge commit): all four jobs passed (frontend, backend, audit, compose-smoke; `audit` is advisory), checked through the GitHub API on 2026-12-23. The test counts and quality checks above were produced in the sandbox before the merge |
| **Not run / unverified** | at the time of this table the CI and sandbox runs used fresh databases only; **migration `0002` has since been applied and verified on the user's Ubuntu deployment (user-confirmed, 2026-12-25/26)**; still unverified: deployment of later code; HTTPS; the real `.env`; Ubuntu Docker image imports; production Argon2 load testing. No route uses the repositories yet. F5 and F3 remain hard BC-T7 prerequisites (not implemented) |
| **Interpretations to review** | `user_agent` is sanitised and truncated, not rejected, when too long; rotation also requires the token to be unexpired; `lower(username)` is Python `lower()` on write and PostgreSQL `lower()` on comparison, so non-ASCII case folding is only partly guaranteed until BC-T9 restricts the username character set; the older case-sensitive `uq_users_username` is kept |

## BC-T3 results (2026-12-20/21, sandbox; squash-merged to `main` as `97ff061`, PR #5)

| Check | Result |
|---|---|
| `pytest` with local PostgreSQL 16 | **304 passed, 0 skipped** (baseline 143 + 161 new) |
| `pytest` without a database | 298 passed, **6 skipped** (skipped is not passed) |
| `ruff check`, `ruff format --check`, strict `mypy` (45 files) | clean |
| `pip-audit -r backend/requirements/base.txt` | no known vulnerabilities |
| `docker compose config -q` (base, dev, prod) | valid, run with dummy environment values; `.env` not read |
| Sandbox sanity | Argon2id hash `$argon2id$v=19$m=65536,t=3,p=4`, verify and JWT round trip succeed |
| **GitHub Actions** | pull_request run 50833562857 (head `c32d80a`) and push run 51029447481 (`main` @ `97ff061`): both **all four jobs passed** (frontend, backend, audit, compose-smoke; `audit` is advisory). PR #5 is **merged** (squash, `97ff061`); the tests, ruff, ruff format, strict mypy and `pip-audit` results above were produced in the sandbox before the merge |
| **Security follow-up** | independent review of PR #5 (F1, F2, F4, F6 fixed with regression tests; F5 and F3 recorded as hard BC-T7 prerequisites, **not implemented**). The review's 3x raw-length bound was rejected as incorrect (U+1F82 needs 4); the bound is 4x. Token lifetime cap is 60 minutes, not 24 hours, to match the existing `ACCESS_TOKEN_MINUTES` ceiling |
| **Not run / unverified** | deployment; HTTPS; the real `.env`; production Argon2 load testing; the Docker image on the Ubuntu server (`argon2-cffi`/`PyJWT` imports there; CI compose-smoke built the images on a runner only); Argon2 memory/concurrency under load (64 MiB per hash, no Compose memory limit); the first-call `dummy_verify` timing; short-circuit timing. No route uses these primitives yet |

## BC-T2 results (2026-12-20; merged to `main` as `3f6a8ac`, PR #3)

Starting point: `main` @ `09e5a2e`. Merged by squash as `3f6a8ac` (tree identical to the PR head `fa72584`). New: `app/api/deps.py`, `app/schemas/common.py`, `app/core/{body_limit,ratelimit,client_ip}.py`, `app/main.py` wiring, `backend/tests/test_api_plumbing.py` (63 tests). No new dependency, migration, route, Docker/Compose or `.env` change; `errors.py` already had the 409/413/429 titles and is unchanged.

| Check | Result |
|---|---|
| `pytest` with local PostgreSQL 16 | **143 passed, 0 skipped** (baseline 80 + 63 new) |
| `pytest` without a database | 137 passed, **6 skipped** (baseline 74 + 63 new; skipped is not passed) |
| import-boundary and repo-hygiene tests | 6 passed |
| `ruff check`, `ruff format --check` | clean |
| `mypy` (strict, 42 files) | no issues |
| `pip-audit -r backend/requirements/base.txt` | no known vulnerabilities |
| `docker compose config -q` (base, dev, prod) | valid (Compose files unchanged) |
| Loopback uvicorn smoke (sandbox, no external traffic) | small JSON 200; oversized JSON 413 problem+json by Content-Length and chunked; large `text/plain` not limited; health 200 |
| **GitHub Actions** | pull_request run 50658090015 (`fa72584`, draft PR #3) and push run 50658930965 (`main` @ `3f6a8ac`) both **success**: frontend, backend, audit, compose-smoke (`audit` is advisory). GitHub-hosted runners with `.env.example` defaults; compose-smoke built the images on a runner |
| **Not run / unverified** | a deployment on your Ubuntu server and the Docker image there; the real `X-Forwarded-For` path through nginx and `TRUSTED_PROXY_CIDRS` on Ubuntu (D-028 still pending); startup with your real `.env`; unknown-query-parameter rejection and rate limiting are **not yet applied to any real route** (opt-in building blocks for BC-T3+) |

## BC-T1 results (2026-12-19/20, sandbox; merged to `main` as `b049fcf`)

| Check | Result |
|---|---|
| `pytest` with local PostgreSQL 16 | **80 passed, 0 skipped** (after the review follow-up; the first BC-T1 commit had 60) |
| `pytest` without a database | 74 passed, **6 skipped** (DB tests; skipped is not passed) |
| `ruff check`, `ruff format --check` | clean |
| `mypy backend/app ml/netsentinel_ml traffic/netsentinel_traffic tests` | no issues, 37 files |
| `pip-audit -r backend/requirements/base.txt` | no known vulnerabilities |
| `docker compose config -q` (base, dev, prod) | valid; `COOKIE_SECURE` is `"false"`, `TRUSTED_PROXY_CIDRS` is `""` |
| **Docker / CI** | Docker image builds with the new requirements **were performed successfully by GitHub Actions compose-smoke** (runs listed above). The sandbox itself has **no Docker daemon**, so no image build or container start ran in the sandbox; only `docker compose config -q` ran there |
| **Not run / unverified** | startup with your real `.env` (never read); a Docker deployment on your Ubuntu server with the new code; HTTPS; `npm audit` in the sandbox (frontend unchanged, not re-run) |

BC-T1 review follow-up (PR #1 review): `AUTH_RATE_LIMIT` now uses full-string validation (trailing newline rejected); `TRUSTED_PROXY_CIDRS` rejects host bits and networks broader than IPv4 /8 or IPv6 /16; `PASSWORD_MIN_LENGTH` and `MAX_JSON_BODY_BYTES` are passed through Compose and documented in `.env.example`. Sandbox checks re-run: ruff, ruff format, mypy, pip-audit, and base/dev/prod `docker compose config -q` all clean. GitHub Actions: pull_request runs 50535464390 (`3b8dae5`), 50621900555 (`0f2fe45`) and 50633456160 (`e510c4a`), and the push run 50637349397 on `main` @ `b049fcf`, all **success** (frontend, backend, audit, compose-smoke; `audit` is advisory).

## Independent whole-project review (2026-12-28, branch `review-fixes-2026-12-28`)

Scope: all code, tests, Docker/CI and tracking files on top of PR #12 (squash-merged as `17cb7c7`; PR #13 is Draft and based on `main` @ `d4933ae`). Fixed: unhandled 500 responses bypassed the request middleware (no `X-Request-ID`, no security headers, `request_id: null`, no request log); request-id pattern accepted a trailing newline; stale README, CHANGELOG, CI comment, ROADMAP date and PROJECT_STATUS statements. **Recorded, not fixed (needs a decision or later task):** Python dependencies are ranges, not a lockfile (reproducibility goal); pre-commit pins ruff `v0.8.6` while CI installs the latest (`ruff>=0.5`), so formatting can differ; non-JSON request bodies are not size-limited by the backend (only nginx's 105 MB cap) until upload routes exist (P5-T5); `/system/ready` is unauthenticated and queries the database on every call; the uvicorn `--proxy-headers` interaction with `TRUSTED_PROXY_CIDRS` is still the unresolved BC-T15 design item; there is **no ML, traffic-processing, detection or dashboard code yet** (M2 to M6 not started), so the headline "AI-powered intrusion detection" requirement is 0% delivered.

## Open issues found by the audit

| # | Issue | State |
|---|---|---|
| 1 | **`LICENSE` on `main` has unresolved merge-conflict markers** (placeholder + MIT "Copyright (c) 2026 mmdr"); contradicts accepted D-018 | User decided: placeholder, no MIT. **Fixed on `main` since `b049fcf`** (checked 2026-12-20: 0 conflict markers, 0 MIT text) |
| 2 | `docker/backend.Dockerfile` changed in `c9b7128` (system trust store) without a decision record | Recorded as D-026; **kept Proposed by the user, change not to be modified**, reason unconfirmed; CI build passed |
| 3 | Alert design references tables that do not exist, lacks IP columns, sorts severity as text | D-025 (Accepted); BC-T10 |
| 4 | FastAPI ignores unknown query parameters (design says 422) | `reject_unknown_query_params` dependency implemented and tested in BC-T2 on probe routes; **opt-in**, so it protects a route only once later tasks attach it (existing health/ready routes stay lenient) |
| 5 | Backend started without `--proxy-headers`; per-IP rate limits would be shared by all users behind nginx | D-028 (Accepted; CIDR verification on the Ubuntu deployment pending); BC-T2 added the trusted-proxy client-IP logic and a per-IP limiter key (in-process tests only); the Dockerfile `--proxy-headers` change is still BC-T15 |
| 6 | `Secure` refresh cookie does not work over plain HTTP; the deployment (user-reported) is HTTP on :8080 and has not been verified by me | D-024 revised: `COOKIE_SECURE` defaults to false; HTTPS must be verified before enabling; plain-HTTP traffic is unencrypted (documented risk) |

Carried over: Python dependencies are version ranges, not a lockfile; `pytest` shows a Starlette `httpx` deprecation warning. Resolved since the last update: the Python 3.12 path is now exercised by CI.

## Blockers / needs from the user

1. BC-T7 had hard prerequisites F5 and F3 (Argon2 concurrency and resource limits; dummy-verify warm-up and timing; see the plan); both are now **implemented as primitives and merged to `main` (PR #12, `17cb7c7`)**, and BC-T7 must still integrate them; migration `0002` was applied and verified on the Ubuntu deployment (user-confirmed; its collision check aborts if existing usernames collide when lower-cased, D-030); BC-T5 is merged (PR #9, `1606a43`); BC-T6 is merged (PR #10, `a60695e`; not deployed); BC-T7 is **not started** and starts only when you say so. Also decide the BC-T15 Uvicorn `--proxy-headers` design (single trust boundary, see above).
2. Tell me why the trust-store change (D-026) was needed, so it can be confirmed.
3. Confirm the README dev-override Compose command (`-f docker-compose.dev.yml`) so P2-T11 can close.
4. HTTPS: not verified. Required before production authentication is exposed to public users and before `COOKIE_SECURE=true` (D-024).
5. Datasets (CICIDS2017, UNSW-NB15): still unconfirmed; needed only for the later ML phase.

## Decision status (see DECISIONS.md)

- **Accepted:** D-003, D-016–D-020, D-023.
- **Accepted 2026-12-19:** D-023 (backend core first, then ML); D-018 reaffirmed; D-024 (with modification: no public auth over plain HTTP), D-025, D-027, D-029; D-028 (verification of CIDRs on the Ubuntu deployment pending). Implementation: see the phase and BC sections above (BC-T1…T6 merged; F3/F5 on PR #12).
- **Accepted (user, 2026-12-22):** D-021 and D-022 (text unchanged, checked against the code and CI) and D-030 (BC-T4 data-layer details).
- **Proposed, implementation checked:** D-026 (observed in repo; CI build passes; **kept Proposed by the user**).
- **Proposed (no objection recorded; work proceeded):** D-001, D-002, D-004–D-015. No decision is "Verified" in the strict sense of user-accepted plus checked.

## Tracking files

| File | State |
|---|---|
| PROJECT_STATUS.md | current (this update) |
| ROADMAP.md | Phase 2: 11 checked, T11 open; Phase 3 (BC): BC-T1, BC-T2 and BC-T3 checked and merged to `main` (BC-T3 via PR #5, `97ff061`), BC-T4 checked and merged to `main` (PR #7, `7e8039f`), BC-T5 checked and merged to `main` (PR #9, `1606a43`), BC-T6 checked and merged to `main` (PR #10, `a60695e`; not deployed), BC-T7…BC-T15 unchecked (not started); ML phase relabelled 3-ML |
| DECISIONS.md | D-001…D-030; D-021, D-022, D-023, D-024 (modified), D-025, D-027, D-028, D-029, D-030 Accepted; D-026 Proposed |
| EXPERIMENT_LOG.md | **unchanged: 0 experiments executed**, 12 planned, all NOT EXECUTED |
