# ROADMAP

Canonical roadmap for NetSentinel AI. Last updated: **2026-12-28** (independent review; F3/F5 and BC-T1…T6 status below)

Legend: `[x]` done **and acceptance criteria verified** · `[ ]` not done · **Pri** P0 (core) · P1 (needed for MVP) · P2 (MVP polish) · P3 (stretch).
`Deps` lists task IDs that must finish first. AC = acceptance criteria (how completion is verified).

Design references: [`docs/architecture/`](docs/architecture/00-technical-design.md) · decisions: [`DECISIONS.md`](DECISIONS.md)

## Milestones

| Milestone | Phase | Status |
|---|---|---|
| M0 Approved design | 1 | **done** — D-003 and Q1–Q5 confirmed by user 2026-12-13 (other decisions remain Proposed) |
| M1 Running skeleton | 2 | in progress — 11 of 12 tasks verified; **T11 open** only because the README dev-compose command (`-f docker-compose.dev.yml`) has not been individually confirmed (the LICENSE fix is on `main` since `b049fcf`) |
| M1b Backend core | 3 (BC) | **in progress — BC-T1 implemented and merged to `main` (PR #1, squash commit `b049fcf`, 2026-12-20; CI success); BC-T2 implemented and merged to `main` (PR #3, squash commit `3f6a8ac`, 2026-12-20; CI success); BC-T3 implemented and merged to `main` (PR #5, squash commit `97ff061`, 2026-12-22; CI success); BC-T4 implemented and merged to `main` (PR #7, squash commit `7e8039f`, 2026-12-23; CI success); BC-T5 implemented and merged to `main` (PR #9, squash commit `1606a43`, 2026-12-25; CI success); BC-T6 implemented and merged to `main` (PR #10, squash commit `a60695e`, 2026-12-26; CI success; not deployed); BC-T7…BC-T15 NOT STARTED** — `docs/roadmap/phase3-backend-core-plan.md`; D-023 **Accepted** 2026-12-19 |
| M2 Reproducible ML pipeline | 3-ML (deferred behind BC, D-023) | not started |
| M3 End-to-end offline detection | 4 | not started |
| M4 Functional web app | 5 | not started |
| M5 Stable, secured MVP | 6 | not started |
| M6 Documented, demonstrable project | 7 | not started |
| M7 Stretch: live capture, Zeek | post-MVP | not started |

---

## Phase 1 — Requirements and Planning  *(complete)*

- [x] **P1-T1** (P0) Inspect repository and environment. AC: findings recorded in `00-technical-design.md` §2. *Verified: repo empty; toolchain probed.*
- [x] **P1-T2** (P0) Scope, feasibility, conflicts, assumptions, risks. AC: §1, §3, §4, §7 of `00-technical-design.md`.
- [x] **P1-T3** (P0) Architecture overview with interfaces and flows. AC: `01-architecture-overview.md` exists, diagrams render.
- [x] **P1-T4** (P0) Dependency map and critical path. AC: `02-dependency-map.md`, diagrams render.
- [x] **P1-T5** (P0) Database design + ER diagram. AC: `03-database-design.md`, ER renders.
- [x] **P1-T6** (P0) API contracts + RBAC matrix. AC: `04-api-contracts.md`.
- [x] **P1-T7** (P0) ML experiment methodology. AC: `docs/academic/experiment_methodology.md`.
- [x] **P1-T8** (P0) Roadmap, decision log, experiment log, status files. AC: four root files exist.
- [x] **P1-T9** (P0) Validate diagrams. AC: all 7 Mermaid diagrams render with `mmdc` *(executed 2026-12-13: 7/7 OK)*.
- [x] **P1-T10** (P0) User review: confirm D-003 and open questions Q1–Q5 in `DECISIONS.md`. Deps: P1-T1..9. AC: user response recorded. *Verified: D-003 Accepted; D-017–D-020 recorded 2026-12-13.*

## Phase 2 — Project Foundation  → M1  *(11 of 12 verified; T11 open; a task is checked only after its acceptance criteria were run)*

- [x] **P2-T1** (P0) Tooling: root `pyproject`/requirements split, ruff, mypy, pytest config, pre-commit, Makefile targets (`lint test fmt`). Deps: P1-T10. AC: `make lint test` run green on empty skeleton. *Verified 2026-12-13: `make lint` (ruff) and `make typecheck` (mypy strict, tsc) pass; `make test` ran. pre-commit config validated (`pre-commit validate-config`) but its hooks were not executed.*
- [x] **P2-T2** (P0) Installable package skeletons `netsentinel_ml`, `netsentinel_traffic`. Deps: T1. AC: `pip install -e` works; import test passes. *Verified 2026-12-13: `pip install -e ml -e traffic` works; import tests pass.*
- [x] **P2-T3** (P0) Backend skeleton: Pydantic Settings, structured JSON logging with request IDs, exception handlers (RFC 7807), `/system/health`, `/system/ready`, API versioning. Deps: T1. AC: API tests for health/ready/error format pass. *Verified 2026-12-13: API tests pass for health, ready (503 + no leakage), RFC 7807 errors, request IDs, security headers, CORS, docs-off-in-production.*
- [x] **P2-T4** (P0) DB layer: SQLAlchemy base, Alembic, initial migration (roles, users, refresh_tokens, audit_logs, system_events, app_settings). Deps: T3, T5. AC: `upgrade head → downgrade base → upgrade head` passes on real PostgreSQL. *Verified 2026-12-13: migration upgrade→downgrade→upgrade passes on real PostgreSQL 16; model/migration drift test passes and was shown to detect an injected change; constraints, UTC timestamps, seeded roles, zero default users tested.*
- [x] **P2-T5** (P0) PostgreSQL test strategy spike (C12): choose embedded/apt/CI-service approach. AC: documented decision; tests run against real Postgres in this environment or are explicitly marked CI-only. *Verified 2026-12-13: decision D-022; DB tests ran against a local PostgreSQL 16 (6 DB tests pass; skipped, not passed, when `TEST_DATABASE_URL` is unset).*
- [x] **P2-T6** (P1) Frontend skeleton: Vite + TS + Tailwind + router + API client + health page + Vitest. AC: `npm run build` and `npm test` pass. *Verified 2026-12-13: `npm run build`, `npm test` (4 tests), lint and typecheck pass; dev server serves the SPA and proxies the API (checked by curl).*
- [x] **P2-T7** (P1) Docker: backend and frontend Dockerfiles (multi-stage, non-root), `docker-compose.yml` + dev/prod overrides, health checks, named volumes. Deps: T3, T4, T6. AC: `docker compose config` valid (verified here); **startup verified on a Docker-capable host** (separate checkbox below). *Verified: `docker compose config` OK for base/dev/prod (2026-12-13); images built and the stack started with `--wait` by GitHub Actions run 49521776835 (2026-12-15, `compose-smoke` success, checked by me via `gh` on 2026-12-19) and by the user locally (user-reported). Dockerfile was later changed in `c9b7128` (system trust store, D-026).*
- [x] **P2-T7b** (P1) Compose startup smoke test executed **by the user** on a Docker-capable host (D-019), following `docs/deployment/verification.md`. Deps: T7. AC: user reports results; recorded in status. *Verified (with limits): the user reported on 2026-12-19 that Compose deployment, backend readiness and migrations were verified on their Ubuntu 24.04 server; GitHub Actions `compose-smoke` independently got HTTP 200 from `/api/v1/system/ready` through nginx. **Not provided to me:** per-step results for `docs/deployment/verification.md` §3.x–§7 (persistence, DB-down behaviour, production profile, backup/restore), so those remain individually unconfirmed.*
- [x] **P2-T8** (P1) `.env.example`, secret handling policy, config doc. AC: app fails fast on missing required secrets; no secrets in repo (scan). *Verified 2026-12-13: config tests prove startup fails on missing/short/placeholder `SECRET_KEY`; `.env.example` placeholders are rejected by the app; heuristic grep scan found no secrets (no dedicated scanner available; CI file contains a disclosed throwaway DB password).*
- [x] **P2-T9** (P1) CI workflow (lint, tests with Postgres service, build, compose smoke, audit). AC: workflow file valid; first run result recorded. *Verified: workflow ran on GitHub — run 49297903372 (2026-12-14) and run 49521776835 (2026-12-15), both success; latest run: frontend, backend (Python 3.12), audit and compose-smoke jobs all success. `audit` is advisory (`continue-on-error`). `pre-commit` hooks are still not executed anywhere.*
- [x] **P2-T10** (P2) Import-boundary test enforcing D-001 rules. AC: test fails when a forbidden import is introduced (demonstrated). *Verified 2026-12-13: `tests/test_import_boundaries.py` passes on the repo and was shown to fail on a deliberately violating tree.*
- [ ] **P2-T11** (P2) README skeleton, CONTRIBUTING, CHANGELOG, LICENSE placeholder. AC: files exist; README commands actually work. *OPEN: README, CONTRIBUTING, CHANGELOG written and non-Docker README commands run (2026-12-13). The `LICENSE` conflict markers were fixed: the D-018 placeholder is on `main` since `b049fcf` (PR #1; checked 2026-12-20: 0 conflict markers, 0 MIT text). Still OPEN because the README dev-override Compose command was not individually confirmed.*

## Phase 3 (BC) — Backend Core  → M1b  *(BC-T1 implemented and merged to `main` via PR #1; BC-T2 implemented and merged to `main` via PR #3; BC-T3 implemented and merged to `main` via PR #5 (`97ff061`); BC-T4 implemented and merged to `main` via PR #7 (`7e8039f`); BC-T5 implemented and merged to `main` via PR #9 (`1606a43`); BC-T6 implemented and merged to `main` via PR #10 (`a60695e`; not deployed); BC-T7 onward NOT STARTED; D-023, D-024 (with modification), D-025, D-027, D-028 (CIDR verification pending), D-029 Accepted; D-026 stays Proposed)*

Full specification per task (files, dependencies, endpoints, security, tests, acceptance): [`docs/roadmap/phase3-backend-core-plan.md`](docs/roadmap/phase3-backend-core-plan.md).
Out of scope: ML, PCAP/flow processing, frontend pages, live capture. Viewer **cannot** export; Admin and Analyst can (D-020).

- [x] **BC-T1** (P0) Dependencies (`argon2-cffi`, `PyJWT`, `slowapi`, `email-validator`) and settings; `COOKIE_SECURE` defaults to **false** and HTTPS must be verified before enabling it; `docs/deployment/cookies-and-https.md`. Deps: user approval of D-024…D-029. AC: app starts with existing `.env`; `make check` and `pip-audit` clean; CI green. Exact changes: `docs/roadmap/bc-t1-change-preview.md`. *Implemented 2026-12-19/20 on review branch `review/phase3-backend-core-plan` and squash-merged to `main` as `b049fcf` (PR #1, 2026-12-20). Verified in the sandbox: `pytest` 80 passed, 0 skipped with PostgreSQL 16 (74 passed, 6 skipped without it; includes the review follow-up fixes); `ruff check`/`ruff format --check` clean; `mypy` strict clean (37 files); `pip-audit -r backend/requirements/base.txt` no known vulnerabilities; `docker compose config -q` valid for base, dev and prod with `COOKIE_SECURE: "false"`. **GitHub Actions:** pull_request runs 50535464390 (`3b8dae5`), 50621900555 (`0f2fe45`), 50633456160 (`e510c4a`) and push run 50637349397 on `main` @ `b049fcf` all success (frontend, backend, audit, compose-smoke; `audit` is advisory); the compose-smoke job built the images with the new requirements on a CI runner. **NOT verified:** startup against the user's real `.env`, a Docker deployment on the user's server, HTTPS, proxy CIDRs on the Ubuntu deployment (D-028), `npm audit` in the sandbox (frontend untouched).*
- [x] **BC-T2** (P0) API plumbing: pagination, strict query params (422 on unknown), JSON body limit, rate limiter, trusted-proxy client IP. Deps: T1. AC: unit tests pass. *Implemented 2026-12-20 and squash-merged to `main` as `3f6a8ac` (PR #3; tree identical to the reviewed head `fa72584`). Verified in the sandbox: `pytest` 143 passed, 0 skipped with PostgreSQL 16 (137 passed, 6 skipped without; baseline 80/74 plus 63 new tests); ruff, ruff format, strict mypy, import-boundary and hygiene tests clean; `pip-audit` clean; Compose configs valid (unchanged); loopback uvicorn smoke of the body limit. **GitHub Actions:** pull_request run 50658090015 (`fa72584`) and push run 50658930965 (`main` @ `3f6a8ac`) both success (frontend, backend, audit, compose-smoke; `audit` advisory). **NOT verified:** the real nginx `X-Forwarded-For` path and trusted-proxy CIDRs on the Ubuntu server (D-028 pending), the BC-T15 Uvicorn `--proxy-headers` interaction (design unresolved), a deployment on the Ubuntu server, HTTPS, startup with the user's real `.env`. Strict-query and rate-limit helpers are opt-in building blocks, not yet attached to real routes (BC-T3+).*
- [x] **BC-T3** (P0) Password hashing (Argon2id), password policy, JWT and refresh-token primitives. Deps: T1. AC: tests incl. `alg=none`/tamper/expiry rejection. *Implemented 2026-12-20 and **squash-merged to `main` as `97ff061` (PR #5, 2026-12-22)**; **GitHub Actions: pull_request run 50833562857 (head `c32d80a`) and push run 51029447481 (`main` @ `97ff061`) both passed all four jobs (`audit` is advisory)**. Sandbox: `pytest` 304 passed with PostgreSQL 16 (298 passed, 6 skipped without); a security follow-up from the independent review (surrogate/noncharacter rejection, ASCII-only tokens, 60-minute lifetime cap, raw-length pre-check) is included. BC-T7 carries hard prerequisites F5 (Argon2 concurrency, memory limit, rate limiting, load test) and F3 (dummy-hash warm-up); ruff, strict mypy, import-boundary and hygiene tests clean; `pip-audit` clean; Compose configs valid. 12-character minimum kept as a project requirement; no NIST SP 800-63B-4 claim. **NOT verified:** the Docker image on the Ubuntu server (`argon2-cffi`/`PyJWT` imports), deployment, HTTPS, the real `.env`, production Argon2 load testing; F5 and F3 are not implemented; nothing is wired to routes yet.*
- [x] **BC-T4** (P0) Migration `0002` + user/refresh-token repositories. Deps: T3. AC: up/down/up + drift on PostgreSQL. *Implemented 2026-12-22 and **squash-merged to `main` as `7e8039f` (PR #7, 2026-12-23)**; **GitHub Actions: pull_request run 51304294747 (head `582b934`) and push run 51306942728 (`main` @ `7e8039f`) both passed all four jobs (`audit` is advisory)**. Sandbox (before the merge): `pytest` 367 passed with PostgreSQL 16 (299 passed, 68 skipped without); ruff, strict mypy and `pip-audit` clean; Compose configs valid. Decisions D-021, D-022 accepted and D-030 recorded. **Migration `0002` was applied and verified on the user's Ubuntu deployment (user-confirmed, after the merge).** **NOT verified:** deployment of later code, HTTPS, the real `.env`; nothing is wired to routes; F3 (dummy-verify warm-up and timing) and F5 (Argon2 concurrency and resource limits) remain hard BC-T7 prerequisites and are not implemented.*
- [x] **BC-T5** (P0) Audit and system-event services (own transaction). Deps: T4. AC: denied/failed rows persist. *Implemented 2026-12-24 and **squash-merged to `main` as `1606a43` (PR #9, 2026-12-25)**; sandbox (before the merge): 502 passed with PostgreSQL 16 (389 passed, 113 skipped without), ruff, strict mypy and `pip-audit` clean. **GitHub Actions: pull_request run 51759451813 (code head `f4640a8`) and run 51760692852 (final head `aaf0c6c`), and push run 51798350397 on `main` @ `1606a43`, passed all four jobs (frontend, backend, audit, compose-smoke; `audit` is advisory).** Not wired to any route. **NOT verified:** Docker image builds, deployment of BC-T5 code, HTTPS, the real `.env`, Ubuntu production images.*
- [ ] **F3/F5 security prerequisites** (hard BC-T7 prerequisites). *Implemented on branch `security-f3-f5-prerequisites` (PR #12, opened 2026-12-27, open and ready for review, **not merged**): startup dummy-verify warm-up, a stored-hash cost guard (encoded m/t/p capped at the current profile before verify) and a shared, bounded, process-wide Argon2 limiter with 503 + `Retry-After` mapping and a backend `mem_limit`. Reusable primitives only: no login endpoint exists, so login rate limiting is **not** complete and BC-T7 must integrate them (contract in the plan). Not verified: container memory behaviour, Argon2 load testing, deployment.* Not checked until merged and BC-T7 integrates them.
- [x] **BC-T6** (P0) *Implemented 2026-12-26 and **squash-merged to `main` as `a60695ed39c07738f8905f37b442bc93fec0d9b4` (PR #10, 2026-12-26)**; **GitHub Actions: pull_request runs 51926862875 (head `6b1e61b`) and 51927799569 (final head `5851d17`), and push run 51929930014 on `main` @ `a60695e`, passed all four jobs (`audit` is advisory)**. Sandbox (before the merge): 615 passed with PostgreSQL 16 (457 passed, 158 skipped without); ruff, strict mypy and `pip-audit` clean. **NOT deployed** (no BC-T6 deployment authorized or performed; the Ubuntu checkout was synced to the commit, user-reported); no login/refresh endpoint exists, so no authentication is exposed. **NOT verified:** HTTPS, Docker image builds, deployment, the real `.env`, production images; F3 and F5 remain hard BC-T7 prerequisites; details in the plan.*  Auth dependency + permission model + route-table "no unprotected route" test. Deps: T3–T5. AC: demonstrated failure on an unprotected scratch route.
- [ ] **BC-T7** (P0) Auth endpoints: login, refresh (rotation, reuse detection, CSRF guard), logout, me, change-password; lockout; rate limit. Deps: T2, T5, T6. AC: auth suite passes; manual curl flow works.
- [ ] **BC-T8** (P0) Bootstrap-admin CLI. Deps: T4, T5. AC: tests pass; **user runs it in Compose** (unverified until then).
- [ ] **BC-T9** (P0) User management API incl. last-admin protection. Deps: T6, T7. AC: role matrix and concurrency tests pass.
- [ ] **BC-T10** (P0) Migration `0003` alerts + models + repository + `AlertService.record_detection` (dedup). Deps: T4. AC: reversible; constraints and dedup tested.
- [ ] **BC-T11** (P0) Alerts API: list/filter/search/detail/acknowledge/status/comments/stats. Deps: T6, T10. AC: every filter, transition and role tested.
- [ ] **BC-T12** (P0) Alert export, CSV/JSON — **viewer 403 (audited), admin and analyst 200**. Deps: T11. AC: role tests, row cap, CSV-injection tests.
- [ ] **BC-T13** (P1) Dashboard and system endpoints (no fabricated values; `null`/`available` flags). Deps: T5, T11. AC: aggregates match hand-computed values; empty DB → `data_origin="none"`.
- [ ] **BC-T14** (P2) Labelled demo-data seeder (refuses production). Deps: T10. AC: rows labelled `demo`; removable.
- [ ] **BC-T15** (P0) Hardening, docs (security, API, verification steps), proxy-header setting, regression and CI. Deps: all. AC: CI green; every documented command executed; remaining unverified items listed.

## Phase 3-ML — ML Pipeline  → M2  *(deferred behind Phase 3 (BC) per user directive 2026-12-19, D-023 Accepted; task IDs keep the P3 prefix)*

- [ ] **P3-T1** (P0) Common feature schema v1: definitions, per-source derivation, `docs/ml/feature_schema.md`, versioned config. Deps: P2-T2. AC: every feature documented; schema loader tests; **D-003 enforcement test**: a deployable model/pipeline rejects any feature outside the common schema, and benchmark artifacts cannot be activated for production inference.
- [ ] **P3-T2** (P0) `DatasetAdapter` base + CICIDS2017 adapter. AC: loads fixtures shaped like the official CSV; header/column validation tests.
- [ ] **P3-T3** (P0) UNSW-NB15 adapter. AC: as above.
- [ ] **P3-T4** (P0) Dataset validation: missing/inf, duplicates (incl. conflicting labels), class distribution, statistics JSON. AC: unit tests on crafted frames.
- [ ] **P3-T5** (P0) Label mapping configs (`configs/labels/`). AC: every native label mapped or explicitly `Other`; test asserts no unmapped labels.
- [ ] **P3-T6** (P0) Splitters S1–S4 (dedupe before split, seeded). AC: tests for determinism, stratification, no row overlap, class presence reporting.
- [ ] **P3-T7** (P0) Preprocessing pipeline (impute, encode, scale; fit on train only; persisted artifact + schema version). AC: leakage test proves val/test unused in fit; train/inference schema equality test.
- [ ] **P3-T8** (P0) Model wrappers RF, XGBoost, Isolation Forest + manifest with SHA-256 + verified load. AC: save/load round trip, tamper test fails closed.
- [ ] **P3-T9** (P0) Evaluation: metrics, FPR, ROC/PR curves, confusion matrix, latency and memory measurement. AC: metrics verified against hand-computed small cases.
- [ ] **P3-T10** (P0) Experiment runner: YAML config → run → `result.json`, `environment.json`, dataset hashes, seeds. AC: same config + seed reproduces identical metrics (tested on fixture data).
- [ ] **P3-T11** (P1) `scripts/log_experiment.py`: generates `EXPERIMENT_LOG.md` entries from `result.json`. AC: golden-file test; refuses to log without result.json.
- [ ] **P3-T12** (P1) Publication figures (matplotlib) from result JSON. AC: figures generated for fixture run.
- [ ] **P3-T13** (P1) Inference module (load active model, predict, confidence/anomaly score) with graceful "no model" behaviour. AC: tests incl. missing-model path.
- [ ] **P3-T14** (P0) **First real experiment** on a user-supplied dataset. Deps: P3-T2..T12 and **user-supplied data** (availability unconfirmed per D-017; never assumed). AC: EXP entry generated from real run. *Blocked until data is available.*
- [ ] **P3-T15** (P1) Docs: dataset preparation guide, ML training guide.

Note: ML tests use small **synthetic fixtures that are labelled as such**; they test code correctness only and never produce reported metrics.

## Phase 4 — Traffic Processing  → M3

- [ ] **P4-T1** (P0) `FlowRecord` + packet parser (Ethernet/IPv4/IPv6/TCP/UDP/ICMP), malformed-safe. Deps: P2-T2. AC: fuzz/malformed PCAP tests do not crash; counters recorded.
- [ ] **P4-T2** (P0) Flow assembler (bidirectional, idle/active timeouts, FIN/RST, TCP flag union). Deps: T1. AC: golden-PCAP tests with hand-computed expectations.
- [ ] **P4-T3** (P0) Streaming `PcapFlowSource` (pcap + pcapng), bounded memory. AC: large synthetic PCAP processed within memory bound.
- [ ] **P4-T4** (P0) Common-schema feature extractor shared with training. Deps: P3-T1, T2. AC: parity test: same inputs → same feature vector via extractor and via dataset path where derivable.
- [ ] **P4-T5** (P0) Rule engine + initial YAML rules (port scan, SYN flood heuristic, high rate). AC: rule tests with positive/negative PCAPs.
- [ ] **P4-T6** (P0) Detection engine (rules + optional ML stages). Deps: T4, T5, P3-T13. AC: works with no model; with a fixture model produces detections.
- [ ] **P4-T7** (P0) Severity policy + alert service (dedup, lifecycle). AC: policy table tests; confidence never alters severity directly (test).
- [ ] **P4-T8** (P0) Ingestion job worker (DB-backed, SKIP LOCKED, cancel, restart recovery). Deps: P2-T4. AC: integration test on real Postgres.
- [ ] **P4-T9** (P1) Demo traffic generator (**clearly labelled synthetic**) + `make demo-ingest`. AC: produces flows and alerts end-to-end.
- [ ] **P4-T10** (P1) Throughput benchmark; decide whether dpkt fallback is needed (log decision). AC: numbers recorded in docs with hardware.

## Phase 5 — Backend API and Dashboard  → M4

- [ ] **P5-T1** (P0) Auth: Argon2id, login, refresh rotation + reuse detection, logout, change password, lockout, rate limits, bootstrap-admin CLI. AC: authentication test suite. *Moved to BC-T3, BC-T7, BC-T8 (D-023).*
- [ ] **P5-T2** (P0) RBAC dependencies + permission matrix tests for every endpoint. AC: parametrised authz test over the full route table. *Moved to BC-T6 (D-023).*
- [ ] **P5-T3** (P0) Audit logging for mutating/auth actions. AC: tests assert entries. *Moved to BC-T5 (D-023).*
- [ ] **P5-T4** (P0) Alerts API (list/filter/search/detail/ack/status/comments/stats). AC: API tests incl. transition rules and pagination bounds. *Moved to BC-T10, BC-T11 (D-023).*
- [ ] **P5-T5** (P0) Traffic API (ingestion upload with validation, jobs, flows, interfaces). AC: oversized/invalid file rejected; magic-byte checks tested.
- [ ] **P5-T6** (P1) Dashboard API aggregates with `data_origin`. AC: tests on seeded DB. *Moved to BC-T13 (D-023).*
- [ ] **P5-T7** (P1) Models/Datasets/Experiments APIs (read, register, validate job, import results, activate model with hash check). AC: tests incl. path-traversal and hash-mismatch cases.
- [ ] **P5-T8** (P1) System API (health, info, events, audit, settings) and users API. AC: last-admin protection test. *Moved to BC-T9, BC-T13 (system settings deferred: no consumer yet) (D-023).*
- [ ] **P5-T9** (P1) Reports + CSV/JSON export (streamed, row-capped, audited). AC: tests incl. CSV injection escaping. *Moved to BC-T12 (alert export only; `/reports` remains here) (D-023).*
- [ ] **P5-T10** (P0) Frontend: Login, auth context with in-memory token + refresh. AC: component + integration tests.
- [ ] **P5-T11** (P0) Frontend: Overview, Alerts, Alert Details, Network Traffic. AC: loading/error/empty states tested; real API data.
- [ ] **P5-T12** (P1) OpenAPI → TypeScript types generation. AC: CI check fails on drift.
- [ ] **P5-T13** (P2) Frontend: ML Models, Datasets, Experiment Results (ROC/PR/confusion/importance), System Monitoring, User Management, Settings. AC: pages render real data; demo data labelled.
- [ ] **P5-T14** (P2) Responsive layout and accessibility pass. AC: checked at mobile/desktop widths.

## Phase 6 — Integration and Security  → M5

- [ ] **P6-T1** (P0) End-to-end integration test: upload PCAP → alerts visible via API. AC: automated, passing.
- [ ] **P6-T2** (P0) Security review vs OWASP ASVS/Top 10 checklist (documented, with findings and fixes). AC: `docs/security/` checklist with evidence per item.
- [ ] **P6-T3** (P0) Dependency scans (`pip-audit`, `npm audit`) and secret scan. AC: results recorded; high/critical addressed or justified.
- [ ] **P6-T4** (P1) Security headers, CORS tests, upload abuse tests, SQLi/XSS probes against own API. AC: tests pass.
- [ ] **P6-T5** (P1) Index validation with `EXPLAIN` on large synthetic data; tune. AC: findings logged in DECISIONS.
- [ ] **P6-T6** (P1) Docker deployment verification on a Docker-capable host, backup/restore drill. AC: recorded results.
- [ ] **P6-T7** (P2) Performance improvements from benchmarks.
- [ ] **P6-T8** (P2) Retention job tests.

## Phase 7 — Documentation and Academic Preparation  → M6

- [ ] **P7-T1** (P0) Core docs: README, CONTRIBUTING, CHANGELOG, installation, development, deployment, user manual, ML training, dataset preparation, experiment reproduction, security, troubleshooting. AC: every command in docs was executed.
- [ ] **P7-T2** (P0) Academic skeleton files (`abstract_draft`, `introduction`, `related_work`, `methodology`, `experimental_setup`, `results_template`, `conclusion_template`, `references`). AC: no unverified citations; implemented vs future work separated.
- [ ] **P7-T3** (P1) Run available experiments, generate tables/figures. AC: all numbers traceable to `result.json`.
- [ ] **P7-T4** (P1) Presentation outline and demo scenarios.
- [ ] **P7-T5** (P1) Final doc-vs-implementation audit. AC: checklist signed off in PROJECT_STATUS.

## Post-MVP / Stretch (P3)

- [ ] Live capture collector (D-014), interface authorisation flow, UI banner.
- [ ] Zeek `conn.log` adapter.
- [ ] `POST /experiments/run` background training.
- [ ] Redis-backed rate limiting; monthly partitioning of flows; SIEM export.

---

## Definition of Done tracker (spec §12) — verified items only

| Item | Verified |
|---|:--:|
| App starts using documented instructions | ☐ |
| Backend functional | ☐ |
| Frontend talks to backend | ☐ |
| PostgreSQL migrations work | ☐ |
| Authentication works | ☐ |
| PCAP ingestion works | ☐ |
| Feature extraction works | ☐ |
| At least one ML model trained | ☐ |
| All three model pipelines implemented | ☐ |
| Inference works | ☐ |
| Alerts generated and stored | ☐ |
| Dashboard shows real application data | ☐ |
| Automated tests pass | ☐ |
| Docker deployment works | ☐ |
| Documentation matches implementation | ☐ |
| Experiments reproducible | ☐ |
| Limitations documented | ☐ (partial: design-stage limitations only) |
