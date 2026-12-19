# PROJECT_STATUS

Last updated: **2026-12-19** · Audit of GitHub `main` @ `c9b7128`, Phase 3 (Backend Core) planning, user review round 1 (review branch `review/phase3-backend-core-plan`, not merged)

## Current phase

- **Phase 2 — Project Foundation: 11 of 12 tasks verified; T11 open** (the `LICENSE` on `main` is still corrupted; the fix exists only on the unmerged review branch).
- **Phase 3 (Backend Core, "BC"): plan written, nothing implemented.** Specification: `docs/roadmap/phase3-backend-core-plan.md`. The order change (backend before the ML pipeline) is **D-023, Accepted** by the user on 2026-12-19.
- The ML pipeline (original Phase 3, now "Phase 3-ML") has not started and is deferred.

## Verified

| Item | Evidence |
|---|---|
| P2-T1…T6, T8, T10 | as recorded 2026-12-13; re-checked 2026-12-19: `pytest` **33 passed, 0 skipped** on the GitHub clone with a local PostgreSQL 16; `ruff check` and `ruff format --check` clean |
| P2-T7 Docker images and Compose | GitHub Actions run 49521776835 (2026-12-15): `docker compose up -d --build --wait` succeeded; I queried the job steps with `gh` on 2026-12-19 |
| P2-T9 CI | two runs on GitHub, both success (2026-12-14, 2026-12-15); latest run: frontend, backend (Python 3.12), audit, compose-smoke all success |
| `/api/v1/system/ready` through nginx | `curl` step in `compose-smoke` returned success |
| P2-T7b Compose startup | **user-reported** (2026-12-19) plus the CI evidence above |

## Unverified or only reported

- **User-reported, outputs not seen by me:** the local Docker deployment, healthy readiness, healthy migrations, "initial automated tests executed".
- **Not individually confirmed:** `docs/deployment/verification.md` §3.x–§7 (persistence across restart, behaviour with the DB stopped, production profile, backup/restore drill).
- `pre-commit` hooks have never been executed.
- The dev-override Compose command in the README (`-f docker-compose.dev.yml`) was not individually confirmed.
- Proxy-header / real-client-IP behaviour on your server (relevant to BC-T2/T7, D-028).

## Open issues found by the audit

| # | Issue | State |
|---|---|---|
| 1 | **`LICENSE` on `main` has unresolved merge-conflict markers** (placeholder + MIT "Copyright (c) 2026 mmdr"); contradicts accepted D-018 | User decided: placeholder, no MIT. **Fixed on the review branch only; `main` is unchanged until merged** |
| 2 | `docker/backend.Dockerfile` changed in `c9b7128` (system trust store) without a decision record | Recorded as D-026 (Proposed); CI build passes |
| 3 | Alert design references tables that do not exist, lacks IP columns, sorts severity as text | D-025 (Proposed) |
| 4 | FastAPI ignores unknown query parameters (design says 422) | planned in BC-T2 |
| 5 | Backend started without `--proxy-headers`; per-IP rate limits would be shared by all users behind nginx | D-028 (Proposed); BC-T2/T15 |
| 6 | `Secure` refresh cookie does not work over plain HTTP; the verified deployment is HTTP on :8080 | D-024 revised: `COOKIE_SECURE` defaults to false; HTTPS must be verified before enabling; plain-HTTP traffic is unencrypted (documented risk) |

Carried over: Python dependencies are version ranges, not a lockfile; `pytest` shows a Starlette `httpx` deprecation warning. Resolved since the last update: the Python 3.12 path is now exercised by CI.

## Blockers / needs from the user

1. Review the full text of **D-024…D-029** and approve, change or reject each (they stay Proposed until then).
2. Approve the exact **BC-T1** changes in `docs/roadmap/bc-t1-change-preview.md` before any code is touched.
3. Decide when to merge the review branch (LICENSE fix, plan, tracking updates) into `main`.
4. HTTPS: not verified. Needed before `COOKIE_SECURE=true`; no action required for BC-T1.
5. Datasets (CICIDS2017, UNSW-NB15): still unconfirmed; needed only for the later ML phase.

## Decision status (see DECISIONS.md)

- **Accepted:** D-003, D-016–D-020, D-023.
- **Proposed, implementation checked:** D-021, D-022, D-026 (observed in repo; CI build passes).
- **Accepted 2026-12-19:** D-023 (backend core first, then ML); D-018 reaffirmed.
- **Proposed, under user review, no implementation:** D-024 (revised for HTTP), D-025, D-027, D-028, D-029.
- **Proposed (no objection recorded; work proceeded):** D-001, D-002, D-004–D-015. No decision is "Verified" in the strict sense of user-accepted plus checked.

## Tracking files

| File | State |
|---|---|
| PROJECT_STATUS.md | current (this update) |
| ROADMAP.md | Phase 2: 11 checked, T11 open; Phase 3 (BC) added with 15 unchecked tasks; ML phase relabelled 3-ML; moved P5 backend tasks annotated |
| DECISIONS.md | D-001…D-029; D-023 Accepted; D-024…D-029 Proposed (D-024 revised) |
| EXPERIMENT_LOG.md | **unchanged: 0 experiments executed**, 12 planned, all NOT EXECUTED |
