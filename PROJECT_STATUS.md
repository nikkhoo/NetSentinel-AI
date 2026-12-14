# PROJECT_STATUS

Last updated: **2026-12-13** · End of Phase 2 work session

## Current phase

**Phase 2 — Project Foundation: substantially implemented; 8 of 12 tasks verified, 4 open** (T7 Docker images, T7b compose startup, T9 CI run, T11 README Docker commands — all blocked on a Docker daemon or a CI run, which the authors' sandbox lacks). Phase 3 has **not** been started.

## Completed and verified (Phase 2)

| Task | Evidence |
|---|---|
| P2-T1 tooling | `make lint`, `make typecheck` pass (ruff, mypy strict, ESLint, tsc) |
| P2-T2 package skeletons | editable installs + import tests |
| P2-T3 backend skeleton | 14 API/config tests |
| P2-T4 DB layer + migration | up→down→up on PostgreSQL 16; drift test (proven to detect change) |
| P2-T5 Postgres test strategy | D-022; DB tests run locally, skip when no server |
| P2-T6 frontend skeleton | build + 4 tests + lint + typecheck; dev proxy checked |
| P2-T8 env/secrets policy | fail-fast tests, placeholder rejection, secret grep scan |
| P2-T10 import boundaries | test passes; shown to fail on a violation |

Phase 1 (design) remains complete: P1-T1…T10.

## Open / partial (not verified)

| Task | State |
|---|---|
| P2-T7 Docker | Dockerfiles + Compose written; `docker compose config` OK; **images never built** |
| P2-T7b Compose startup | **UNVERIFIED** — for the user; see `docs/deployment/verification.md` |
| P2-T9 CI | workflow written, YAML valid, **never run** |
| P2-T11 docs | files written; README Docker commands unverified |

## Latest test results (executed 2026-12-13)

| Command | Result |
|---|---|
| `make lint` | pass |
| `make typecheck` | pass (37 Python files; frontend tsc) |
| `pytest` **with** local PostgreSQL 16 (`TEST_DATABASE_URL` set) | **33 passed, 0 skipped** |
| `pytest` **without** a database | 27 passed, **6 skipped** (DB tests; skipped ≠ passed) |
| `npm test` (Vitest) | 4 passed |
| `npm run build` | success |
| `make compose-config` | pass (static only) |
| `pip-audit` (backend runtime deps) / `npm audit` | no known vulnerabilities / 0 vulnerabilities |
| Mermaid diagrams | 7/7 render |
| Docker build/run, CI run, pre-commit hooks | **not run** |

## Known limitations and issues

- No Docker validation of any kind beyond static config (D-019).
- CI Postgres service now uses passwordless `trust` auth (no credential in the repo); workflow still never run.
- Python dependencies are version ranges, not a lockfile (reproducibility gap; to be addressed before release).
- `pytest` emits a Starlette deprecation warning about `httpx` in `TestClient` (harmless now; revisit on upgrade).
- `app_settings`, audit and system-event tables exist but nothing writes to them yet; audit-log append-only DB privileges are planned for Phase 6.
- Python 3.13 is used locally; containers/CI target 3.12 (D-015): the 3.12 path is unexercised here.
- No authentication, ingestion, ML or detection code exists yet.

## Blockers / needs from the user

1. Run `docs/deployment/verification.md` and report results (unblocks P2-T7, T7b, T11, and confirms D-019 items).
2. Push to GitHub (or run `make check` in CI) so P2-T9 can record a first run — optional but recommended.
3. Datasets (CICIDS2017, UNSW-NB15): availability unconfirmed; required only for P3-T14.

## Decision status (see DECISIONS.md)

- **Accepted:** D-003, D-016–D-020.
- **Proposed, implementation checked:** D-021, D-022.
- **Proposed (no objection recorded; work proceeded on them):** D-001, D-002, D-004–D-015. None is "Verified" in the strict sense of user-accepted + checked.

## Tracking files

| File | State |
|---|---|
| PROJECT_STATUS.md | current |
| ROADMAP.md | Phase 1 complete; Phase 2: 8 checked, 4 open with notes; Phase 3–7 untouched |
| DECISIONS.md | D-001…D-022 + resolved questions |
| EXPERIMENT_LOG.md | **unchanged: 0 experiments executed**, 12 planned, all NOT EXECUTED |
