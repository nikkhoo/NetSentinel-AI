# ROADMAP

Canonical roadmap for NetSentinel AI. Last updated: **2026-12-13** (end of Phase 1).

Legend: `[x]` done **and acceptance criteria verified** · `[ ]` not done · **Pri** P0 (core) · P1 (needed for MVP) · P2 (MVP polish) · P3 (stretch).
`Deps` lists task IDs that must finish first. AC = acceptance criteria (how completion is verified).

Design references: [`docs/architecture/`](docs/architecture/00-technical-design.md) · decisions: [`DECISIONS.md`](DECISIONS.md)

## Milestones

| Milestone | Phase | Status |
|---|---|---|
| M0 Approved design | 1 | **done** — D-003 and Q1–Q5 confirmed by user 2026-12-13 (other decisions remain Proposed) |
| M1 Running skeleton | 2 | in progress — 8 of 12 tasks verified; T7, T7b, T9, T11 open (all need a Docker daemon or a CI run) |
| M2 Reproducible ML pipeline | 3 | not started |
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

## Phase 2 — Project Foundation  → M1  *(in progress; a task is checked only after its acceptance criteria were run)*

- [x] **P2-T1** (P0) Tooling: root `pyproject`/requirements split, ruff, mypy, pytest config, pre-commit, Makefile targets (`lint test fmt`). Deps: P1-T10. AC: `make lint test` run green on empty skeleton. *Verified 2026-12-13: `make lint` (ruff) and `make typecheck` (mypy strict, tsc) pass; `make test` ran. pre-commit config validated (`pre-commit validate-config`) but its hooks were not executed.*
- [x] **P2-T2** (P0) Installable package skeletons `netsentinel_ml`, `netsentinel_traffic`. Deps: T1. AC: `pip install -e` works; import test passes. *Verified 2026-12-13: `pip install -e ml -e traffic` works; import tests pass.*
- [x] **P2-T3** (P0) Backend skeleton: Pydantic Settings, structured JSON logging with request IDs, exception handlers (RFC 7807), `/system/health`, `/system/ready`, API versioning. Deps: T1. AC: API tests for health/ready/error format pass. *Verified 2026-12-13: API tests pass for health, ready (503 + no leakage), RFC 7807 errors, request IDs, security headers, CORS, docs-off-in-production.*
- [x] **P2-T4** (P0) DB layer: SQLAlchemy base, Alembic, initial migration (roles, users, refresh_tokens, audit_logs, system_events, app_settings). Deps: T3, T5. AC: `upgrade head → downgrade base → upgrade head` passes on real PostgreSQL. *Verified 2026-12-13: migration upgrade→downgrade→upgrade passes on real PostgreSQL 16; model/migration drift test passes and was shown to detect an injected change; constraints, UTC timestamps, seeded roles, zero default users tested.*
- [x] **P2-T5** (P0) PostgreSQL test strategy spike (C12): choose embedded/apt/CI-service approach. AC: documented decision; tests run against real Postgres in this environment or are explicitly marked CI-only. *Verified 2026-12-13: decision D-022; DB tests ran against a local PostgreSQL 16 (6 DB tests pass; skipped, not passed, when `TEST_DATABASE_URL` is unset).*
- [x] **P2-T6** (P1) Frontend skeleton: Vite + TS + Tailwind + router + API client + health page + Vitest. AC: `npm run build` and `npm test` pass. *Verified 2026-12-13: `npm run build`, `npm test` (4 tests), lint and typecheck pass; dev server serves the SPA and proxies the API (checked by curl).*
- [ ] **P2-T7** (P1) Docker: backend and frontend Dockerfiles (multi-stage, non-root), `docker-compose.yml` + dev/prod overrides, health checks, named volumes. Deps: T3, T4, T6. AC: `docker compose config` valid (verified here); **startup verified on a Docker-capable host** (separate checkbox below). *PARTIAL, not checked: Dockerfiles and Compose files written; `docker compose config` passes for base/dev/prod and refuses to run without required secrets; **images have never been built** (no reachable Docker daemon here).*
- [ ] **P2-T7b** (P1) Compose startup smoke test executed **by the user** on a Docker-capable host (D-019), following `docs/deployment/verification.md`. Deps: T7. AC: user reports results; recorded in status. *Cannot be verified in this sandbox (no reachable Docker daemon).* *Instructions ready in `docs/deployment/verification.md`. Not run.*
- [x] **P2-T8** (P1) `.env.example`, secret handling policy, config doc. AC: app fails fast on missing required secrets; no secrets in repo (scan). *Verified 2026-12-13: config tests prove startup fails on missing/short/placeholder `SECRET_KEY`; `.env.example` placeholders are rejected by the app; heuristic grep scan found no secrets (no dedicated scanner available; CI file contains a disclosed throwaway DB password).*
- [ ] **P2-T9** (P1) CI workflow (lint, tests with Postgres service, build, compose smoke, audit). AC: workflow file valid; first run result recorded. *PARTIAL, not checked: workflow written and YAML-valid; **never executed** (no CI run exists), so no first-run result to record.*
- [x] **P2-T10** (P2) Import-boundary test enforcing D-001 rules. AC: test fails when a forbidden import is introduced (demonstrated). *Verified 2026-12-13: `tests/test_import_boundaries.py` passes on the repo and was shown to fail on a deliberately violating tree.*
- [ ] **P2-T11** (P2) README skeleton, CONTRIBUTING, CHANGELOG, LICENSE placeholder. AC: files exist; README commands actually work. *PARTIAL, not checked: README, CONTRIBUTING, CHANGELOG, LICENSE written; README non-Docker commands (`make install`, `make migrate`, uvicorn, `npm run dev`) were run and work; README Docker commands are unverified pending P2-T7b.*

## Phase 3 — ML Pipeline  → M2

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

- [ ] **P5-T1** (P0) Auth: Argon2id, login, refresh rotation + reuse detection, logout, change password, lockout, rate limits, bootstrap-admin CLI. AC: authentication test suite.
- [ ] **P5-T2** (P0) RBAC dependencies + permission matrix tests for every endpoint. AC: parametrised authz test over the full route table.
- [ ] **P5-T3** (P0) Audit logging for mutating/auth actions. AC: tests assert entries.
- [ ] **P5-T4** (P0) Alerts API (list/filter/search/detail/ack/status/comments/stats). AC: API tests incl. transition rules and pagination bounds.
- [ ] **P5-T5** (P0) Traffic API (ingestion upload with validation, jobs, flows, interfaces). AC: oversized/invalid file rejected; magic-byte checks tested.
- [ ] **P5-T6** (P1) Dashboard API aggregates with `data_origin`. AC: tests on seeded DB.
- [ ] **P5-T7** (P1) Models/Datasets/Experiments APIs (read, register, validate job, import results, activate model with hash check). AC: tests incl. path-traversal and hash-mismatch cases.
- [ ] **P5-T8** (P1) System API (health, info, events, audit, settings) and users API. AC: last-admin protection test.
- [ ] **P5-T9** (P1) Reports + CSV/JSON export (streamed, row-capped, audited). AC: tests incl. CSV injection escaping.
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
