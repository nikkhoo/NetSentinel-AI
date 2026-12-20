# PROJECT_STATUS

Last updated: **2026-12-20** · GitHub `main` @ `b049fcf` (PR #1 squash-merged 2026-12-20; push CI run 50637349397 success). Earlier audit of `main` @ `c9b7128` (2026-12-19)

## Current phase

- **Phase 2 — Project Foundation: 11 of 12 tasks verified; T11 open** (the `LICENSE` conflict is fixed on `main` since `b049fcf`; T11 stays open only because the README dev-override Compose command was not individually confirmed).
- **Phase 3 (Backend Core, "BC"): BC-T1 implemented and merged to `main` via PR #1 (`b049fcf`); BC-T2…T15 not started.** Specification: `docs/roadmap/phase3-backend-core-plan.md`. The order change (backend before the ML pipeline) is **D-023, Accepted** by the user on 2026-12-19.
- The ML pipeline (original Phase 3, now "Phase 3-ML") has not started and is deferred.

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
- Proxy-header / real-client-IP behaviour on your server (relevant to BC-T2/T7, D-028).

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

## Open issues found by the audit

| # | Issue | State |
|---|---|---|
| 1 | **`LICENSE` on `main` has unresolved merge-conflict markers** (placeholder + MIT "Copyright (c) 2026 mmdr"); contradicts accepted D-018 | User decided: placeholder, no MIT. **Fixed on `main` since `b049fcf`** (checked 2026-12-20: 0 conflict markers, 0 MIT text) |
| 2 | `docker/backend.Dockerfile` changed in `c9b7128` (system trust store) without a decision record | Recorded as D-026; **kept Proposed by the user, change not to be modified**, reason unconfirmed; CI build passed |
| 3 | Alert design references tables that do not exist, lacks IP columns, sorts severity as text | D-025 (Accepted); BC-T10 |
| 4 | FastAPI ignores unknown query parameters (design says 422) | planned in BC-T2 |
| 5 | Backend started without `--proxy-headers`; per-IP rate limits would be shared by all users behind nginx | D-028 (Accepted; CIDR verification on the Ubuntu deployment pending); BC-T2/T15 |
| 6 | `Secure` refresh cookie does not work over plain HTTP; the deployment (user-reported) is HTTP on :8080 and has not been verified by me | D-024 revised: `COOKIE_SECURE` defaults to false; HTTPS must be verified before enabling; plain-HTTP traffic is unencrypted (documented risk) |

Carried over: Python dependencies are version ranges, not a lockfile; `pytest` shows a Starlette `httpx` deprecation warning. Resolved since the last update: the Python 3.12 path is now exercised by CI.

## Blockers / needs from the user

1. Review the documentation-sync branch `bc-t2-api-plumbing`; BC-T2 implementation does not start until you say so.
2. Tell me why the trust-store change (D-026) was needed, so it can be confirmed.
3. Confirm the README dev-override Compose command (`-f docker-compose.dev.yml`) so P2-T11 can close.
4. HTTPS: not verified. Required before production authentication is exposed to public users and before `COOKIE_SECURE=true` (D-024).
5. Datasets (CICIDS2017, UNSW-NB15): still unconfirmed; needed only for the later ML phase.

## Decision status (see DECISIONS.md)

- **Accepted:** D-003, D-016–D-020, D-023.
- **Accepted 2026-12-19:** D-023 (backend core first, then ML); D-018 reaffirmed; D-024 (with modification: no public auth over plain HTTP), D-025, D-027, D-029; D-028 (verification of CIDRs on the Ubuntu deployment pending). Implementation: only the BC-T1 settings exist so far.
- **Proposed, implementation checked:** D-021, D-022, D-026 (observed in repo; CI build passes; **kept Proposed by the user**).
- **Proposed (no objection recorded; work proceeded):** D-001, D-002, D-004–D-015. No decision is "Verified" in the strict sense of user-accepted plus checked.

## Tracking files

| File | State |
|---|---|
| PROJECT_STATUS.md | current (this update) |
| ROADMAP.md | Phase 2: 11 checked, T11 open; Phase 3 (BC): BC-T1 checked (branch only), 14 unchecked; ML phase relabelled 3-ML |
| DECISIONS.md | D-001…D-029; D-023, D-024 (modified), D-025, D-027, D-028, D-029 Accepted; D-026 Proposed |
| EXPERIMENT_LOG.md | **unchanged: 0 experiments executed**, 12 planned, all NOT EXECUTED |
