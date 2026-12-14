# DECISIONS

Append-only log of significant engineering decisions. Decisions are never silently overwritten:
a change is a **new** decision referencing the old one, whose status becomes `Superseded by D-xxx`.

Status values (kept deliberately distinct):
- `Proposed` — made by the engineering team, not yet explicitly confirmed by the user. Work may proceed on it; it can still change.
- `Accepted` — explicitly confirmed by the user (or required by the project specification).
- `Verified` — Accepted **and** its implementation has been executed/checked; the evidence is stated in the entry.
- `Superseded by D-xxx`.

Phase 1 entries were made on **2026-12-13**. On 2026-12-13 the user confirmed D-003 and answered the
open questions (see D-017…D-020). All other Phase 1 decisions remain `Proposed` (work proceeds on them
by default, with no objection recorded); none is `Verified` yet.

---

## D-001 — Modular monolith with one-way layer dependencies
- **Date:** 2026-12-13 · **Status:** Proposed
- **Context:** Nine logical layers are required; the team is small; the product may later be split.
- **Decision:** One deployable backend, plus installable libraries (`netsentinel_ml`, `netsentinel_traffic`) that never import the backend. Interfaces are `typing.Protocol`s.
- **Alternatives:** Microservices from day one; single flat package.
- **Reason:** Simplest thing that keeps seams clean (Engineering Rule 12, spec §6).
- **Consequences:** CLI training/experiments reuse the same libraries; later extraction is mostly mechanical.
- **Disadvantages:** Discipline needed to keep boundaries (mitigated by an import-boundary test, task P2-T10); no independent scaling.

## D-002 — Installable package names differ from top-level directory names
- **Date:** 2026-12-13 · **Status:** Proposed
- **Context:** Suggested layout has top-level `ml/` and `traffic/`, which would be generic import names that collide easily.
- **Decision:** Keep the directories; the Python packages inside are `netsentinel_ml` and `netsentinel_traffic`, installed in editable mode. Add `configs/`, `data/`, `artifacts/` (last two gitignored).
- **Alternatives:** Import as `ml`/`traffic`; single `src/netsentinel` package.
- **Reason:** Avoids import collisions, supports both CLI and backend use.
- **Consequences:** Backend Docker build context is the repo root.
- **Disadvantages:** Slightly more packaging boilerplate.

## D-003 — Two feature tracks: Benchmark (native) and Deployable (common schema)
- **Date:** 2026-12-13 · **Status:** Accepted (user confirmation, 2026-12-13); not yet Verified (no implementation exists)
- **User instruction (verbatim intent):** keep the Benchmark and Deployable tracks strictly separate. Benchmark models use each dataset's **native** features only. Deployable models use **only** the common schema that can also be extracted from PCAP traffic. Enforcement is to be tested in code (task P3-T1/T7: a test that fails if a deployable model receives a non-common feature, or a benchmark model is registered for production inference).
- **Context:** CICIDS2017 (CICFlowMeter, ~78 features) and UNSW-NB15 (Argus/Zeek-derived, 49 features) have different feature sets; our own PCAP extractor reproduces neither. Models trained on native columns cannot score extracted flows.
- **Decision:** (1) Benchmark track on native features for per-dataset paper comparisons only. (2) Deployable track on a versioned **common schema** derivable from both datasets and computable by our extractor; used for production inference and cross-dataset tests.
- **Alternatives:** (a) Re-implement CICFlowMeter fully (high effort, fidelity risk); (b) extract features from raw dataset PCAPs and join labels (very large, label-matching ambiguity); (c) only inference on CSV rows (no real PCAP detection).
- **Reason:** Only option giving honest end-to-end detection on PCAPs with bounded effort, while keeping paper-grade benchmarks.
- **Consequences:** Deployable models use fewer features and will likely score lower than benchmark models; both are reported and never conflated. Feature schema doc and versioning become critical.
- **Disadvantages:** Reduced feature richness; schema design effort up front; some common features differ subtly in semantics between sources (documented per feature).

## D-004 — Scapy-based PCAP flow assembly first; Zeek as optional later adapter
- **Date:** 2026-12-13 · **Status:** Proposed
- **Context:** Spec allows Zeek and/or Scapy. Zeek is not installed and is a heavy dependency; Scapy is pure Python/pip.
- **Decision:** Implement streaming `PcapReader` + own bidirectional flow table (timeouts, FIN/RST handling) in `netsentinel_traffic`. A `ZeekLogSource` adapter (reading `conn.log`) is a P3 task.
- **Alternatives:** Zeek-first; dpkt; tshark.
- **Reason:** Testable with golden PCAPs, no extra service, works offline.
- **Consequences:** We own flow-semantics correctness (tests required). Performance must be benchmarked (risk R5); dpkt is the fallback parser.
- **Disadvantages:** Slower than Zeek/dpkt on large captures.

## D-005 — Background work via DB-backed jobs and an in-process worker
- **Date:** 2026-12-13 · **Status:** Proposed
- **Context:** PCAP ingestion and dataset validation are long-running; "asynchronous processing where appropriate".
- **Decision:** `ingestion_jobs` rows with status; a worker pool inside the backend process claims jobs (`SELECT … FOR UPDATE SKIP LOCKED`). No Celery/Redis in MVP. Model training stays a CLI operation (see C8).
- **Alternatives:** Celery+Redis; RQ; FastAPI BackgroundTasks only.
- **Reason:** Fewer services (Rule 12), restart-safe job state, easy to test.
- **Consequences:** Jobs survive restarts as `queued`/`failed` rows; stale `running` jobs reaped at startup.
- **Disadvantages:** Throughput limited to one node; CPU-heavy work should run in a process pool to avoid blocking the API.

## D-006 — Authentication and authorization design
- **Date:** 2026-12-13 · **Status:** Proposed
- **Context:** Spec requires secure auth, Argon2id, RBAC, rate limiting, secure token handling.
- **Decision:** Argon2id via `argon2-cffi`; JWT access token (15 min, held in SPA memory) + rotating refresh token (hashed in DB, httpOnly/Secure/SameSite=Strict cookie, reuse detection revokes the family); roles `admin`/`analyst`/`viewer` enforced server-side; login lockout/backoff + `slowapi` limits; first admin via CLI bootstrap, no default credentials.
- **Alternatives:** Server-side sessions; JWT in localStorage; OAuth/OIDC.
- **Reason:** Avoids XSS-readable long-lived tokens; stateless API with revocable refresh.
- **Consequences:** CSRF protection needed on refresh/logout; CORS strict.
- **Disadvantages:** More moving parts than sessions; in-memory rate limiter is per-process (R12); no MFA.

## D-007 — Model artifact integrity and storage
- **Date:** 2026-12-13 · **Status:** Proposed
- **Context:** joblib/pickle deserialisation can execute code. Spec forbids committing model binaries.
- **Decision:** Artifacts live in gitignored `artifacts/`; registry stores SHA-256 of model and preprocessor; loading verifies hash and restricts path to the configured artifact root; no upload endpoint. XGBoost saved in native format where possible; sklearn models via joblib.
- **Alternatives:** ONNX export (loses fidelity/effort); signed artifacts.
- **Reason:** Cheap, effective tamper check for single-node trust model.
- **Consequences:** Activation fails closed on hash mismatch.
- **Disadvantages:** Does not protect against a malicious actor who can write both artifact and DB.

## D-008 — Severity derived from policy, not from model confidence
- **Date:** 2026-12-13 · **Status:** Proposed
- **Context:** Spec: "Do not equate model confidence with attack severity."
- **Decision:** `configs/severity_policy.yaml` maps attack category → base severity; corroboration by a second method raises one level (capped); anomaly-only unknown-category alerts are Informational/Low. Confidence only gates alert creation via a threshold chosen on validation data.
- **Alternatives:** confidence buckets → severity; asset-criticality scoring.
- **Reason:** Transparent, auditable, configurable.
- **Consequences:** Policy values are heuristic and labelled so in docs/UI.
- **Disadvantages:** No asset-context awareness in MVP.

## D-009 — Datasets: CICIDS2017 and UNSW-NB15, user-supplied, adapter-based, unified labels
- **Date:** 2026-12-13 · **Status:** Proposed
- **Context:** Spec lists both datasets; no auto-download; datasets must not be committed.
- **Decision:** `DatasetAdapter` per dataset; user places files under `data/`; adapters validate and compute stats; each dataset file hashed; native labels kept plus mapping to unified taxonomy in `configs/labels/`. Licence/usage notes recorded in docs by the user's verification.
- **Alternatives:** Download scripts; single dataset only.
- **Reason:** Meets spec and respects licensing/size constraints.
- **Consequences:** Experiments cannot run until the user supplies data.
- **Disadvantages:** Manual step for the user.

## D-010 — Evaluation protocol (splits, leakage control, Isolation Forest)
- **Date:** 2026-12-13 · **Status:** Proposed
- **Context:** Leakage and imbalance are called out as primary concerns.
- **Decision:** As specified in `docs/academic/experiment_methodology.md`: dedupe before split, drop identifier features, fit-on-train-only, S1–S4 split strategies, test set used once per final config, Isolation Forest trained on benign-only with validation-chosen threshold, 5 seeds for S1, experiment log generated from `result.json`.
- **Alternatives:** Random split only; k-fold CV only.
- **Reason:** Makes reported numbers defensible and exposes optimism of random splits.
- **Consequences:** More experiment runs and engineering of split logic/tests.
- **Disadvantages:** Temporal splits may leave some classes absent from a split (reported).

## D-011 — Database: PostgreSQL 16, SQLAlchemy 2.0, Alembic; typed core columns + JSONB features; retention jobs
- **Date:** 2026-12-13 · **Status:** Proposed
- **Context:** Spec mandates PostgreSQL/SQLAlchemy/Alembic. Flows are high-volume; feature sets evolve.
- **Decision:** See `docs/architecture/03-database-design.md`. `text`+`CHECK` for enums; `inet` for IPs; alerts store an `evidence` snapshot so flow retention can be short; audit log append-only; partitioning deferred until measured.
- **Alternatives:** Wide columns for all features; TimescaleDB; SQLite for tests.
- **Reason:** Flexibility with schema versioning; real-Postgres tests avoid dialect drift.
- **Consequences:** Integration tests require a Postgres server (C12).
- **Disadvantages:** JSONB features are slower to query than columns; acceptable for MVP.

## D-012 — Frontend stack
- **Date:** 2026-12-13 · **Status:** Proposed
- **Decision:** React 18 + TypeScript + Vite + Tailwind + Recharts + TanStack Query + React Router; tests with Vitest and Testing Library; API types generated from OpenAPI.
- **Alternatives:** Next.js; MUI; Chart.js/ECharts.
- **Reason:** Matches spec's preferred stack; SPA suits an authenticated dashboard; Recharts is simple and sufficient.
- **Consequences:** UI shows loading/error/empty states everywhere; demo data is labelled via `data_origin`.
- **Disadvantages:** Recharts limited for very large point counts (aggregate server-side).

## D-013 — YAML rule engine so the product works without an ML model
- **Date:** 2026-12-13 · **Status:** Proposed
- **Context:** Engineering Rule 13; signature/rule detection is a required capability.
- **Decision:** Rules in `configs/rules/*.yaml` (threshold and windowed-count rule types, e.g. distinct destination ports, SYN-heavy flows, high rate), loaded and validated at startup; the detection engine lives in `backend/app/services/detection`.
- **Alternatives:** Embed Suricata/Snort rules; hard-coded Python checks.
- **Reason:** Dependency-free, explainable, testable.
- **Consequences:** Rule coverage is deliberately small and documented; not a replacement for Suricata.
- **Disadvantages:** Stateful windowing adds complexity; limited expressiveness.

## D-014 — Live capture: separate optional collector, disabled by default
- **Date:** 2026-12-13 · **Status:** Proposed
- **Decision:** `LIVE_CAPTURE_ENABLED=false` by default; a separate Compose profile `live` runs a collector with `CAP_NET_RAW`; interface must be explicitly authorised by an admin with a note; start/stop audited; UI banner when active. Implemented after offline path (Rule 14).
- **Alternatives:** Capture inside the backend container; host-networked backend.
- **Reason:** Least privilege; avoids raw-socket capability in the main service.
- **Consequences:** Collector authenticates to the API with a service token (design in P3).
- **Disadvantages:** Extra service and credentials to manage.

## D-015 — Python 3.12 runtime baseline
- **Date:** 2026-12-13 · **Status:** Proposed
- **Context:** Sandbox has Python 3.13; ML wheels are most reliable on 3.12.
- **Decision:** Containers use 3.12; code supports ≥3.11; CI/local also run 3.13 where wheels exist.
- **Alternatives:** 3.13 only.
- **Reason:** Maximises wheel availability for scikit-learn/xgboost/scapy.
- **Disadvantages:** Slight divergence between sandbox and container; mitigated by running tests in both when possible.

## D-016 — Documentation/tracking policy
- **Date:** 2026-12-13 · **Status:** Accepted (required by project spec §14)
- **Decision:** Root files `PROJECT_STATUS.md`, `ROADMAP.md`, `DECISIONS.md`, `EXPERIMENT_LOG.md` are authoritative; `docs/roadmap/` points to `ROADMAP.md` rather than duplicating it; experiment log entries are script-generated from result JSON; a task is checked only after its acceptance criteria are verified.

---

## D-017 — Datasets are not assumed to be present; no synthetic data as benchmark results
- **Date:** 2026-12-13 · **Status:** Accepted (user answer to Q1/Q2)
- **Context:** The user has not confirmed that CICIDS2017 or UNSW-NB15 are available.
- **Decision:** Do not assume datasets are installed. Keep building so datasets can be added later (adapters, validation, configs). Synthetic or fixture data may be used **only** to test code correctness, is always labelled as synthetic, and is never reported as an experimental or benchmark result. `EXPERIMENT_LOG.md` stays at 0 executed experiments until real runs happen.
- **Alternatives:** Generate stand-in data for demo metrics (rejected: violates "never fabricate").
- **Consequences:** P3-T14 (first real experiment) stays blocked on user-supplied data; the UI shows empty states for model metrics.
- **Disadvantages:** No performance numbers until data arrives.

## D-018 — Project licence: "All rights reserved — decision pending"
- **Date:** 2026-12-13 · **Status:** Accepted (user answer to Q3)
- **Decision:** `LICENSE` contains the placeholder text; no open-source licence is granted. Revisit when the user decides.
- **Consequences:** Third-party contributions cannot be accepted until a licence is chosen. Dependencies keep their own licences.

## D-019 — Docker and PostgreSQL verification: prepared here, final run by the user
- **Date:** 2026-12-13 · **Status:** Accepted (user answer to Q4)
- **Decision:** Provide Compose files, CI workflow and a step-by-step verification guide (`docs/deployment/verification.md`) the user runs on their machine. Anything not executed here is labelled **UNVERIFIED** in docs and status files. A Docker-related task is only checked when its acceptance criteria were actually run.
- **Consequences:** `P2-T7b` (compose startup) stays open until the user reports a run.

## D-020 — Export permissions: Admin and Analyst only
- **Date:** 2026-12-13 · **Status:** Accepted (user answer to Q5)
- **Decision:** Viewers cannot export or generate reports. Applies to all CSV/JSON export and `/reports` endpoints. Matches the RBAC matrix in `docs/architecture/04-api-contracts.md`.
- **Consequences:** Authorization tests (P5-T2) must assert 403 for viewers on every export route.

## D-021 — Synchronous SQLAlchemy 2.0 with psycopg 3; case-insensitive e-mail via functional index
- **Date:** 2026-12-13 · **Status:** Proposed · **Implementation checked:** yes (migration + constraint tests passed on PostgreSQL 16, 2026-12-13)
- **Context:** D-011 fixed PostgreSQL/SQLAlchemy/Alembic but not sync vs async, the driver, or how to get case-insensitive e-mail uniqueness. The ER draft assumed the `citext` extension.
- **Decision:** Synchronous engine/sessions (FastAPI runs sync endpoints in a thread pool) with `psycopg[binary]` v3. E-mail stays `text` with a unique index on `lower(email)`; no extension is needed. `DATABASE_URL` may be written `postgresql://...` and is normalised to the psycopg 3 driver. Enums are `text` + `CHECK` constraints; constraint names follow a fixed naming convention.
- **Alternatives:** async SQLAlchemy + asyncpg; `citext` extension.
- **Reason:** Simpler code and testing; CPU-bound ingestion work runs in workers anyway (D-005); avoids requiring extension privileges.
- **Consequences:** Request handlers must stay short; long work goes to jobs. `docs/architecture/03-database-design.md` updated (`email` is `text`).
- **Disadvantages:** Thread-pool concurrency ceiling per process; revisit if API latency under load demands async.

## D-022 — Database test strategy (resolves risk C12)
- **Date:** 2026-12-13 · **Status:** Proposed · **Implementation checked:** yes (33 backend+tooling tests incl. 6 DB tests passed against a local PostgreSQL 16)
- **Context:** Integration tests need a real PostgreSQL (D-011). Correction to Phase 1: the sandbox **does** have a PostgreSQL 16 server installed (binaries under `/usr/lib/postgresql/16/bin`, not on `PATH`); the Phase 1 note "no server found" was wrong.
- **Decision:** DB tests are marked `db`, read `TEST_DATABASE_URL`, create a fresh database per test and drop it afterwards. If the variable is unset they are **skipped, never passed**. Sources of a server: `scripts/dev_postgres.sh` (throwaway local cluster in `.local/`), a Docker container, or the CI service container. CI fails if DB tests are skipped. No SQLite substitute.
- **Alternatives:** SQLite for tests; testcontainers; mocking.
- **Reason:** Prevents dialect drift (JSONB, inet, partial indexes) while keeping the default `pytest` run dependency-free.
- **Consequences:** A plain `make test` without a server reports skips; the status files must state skip counts.
- **Disadvantages:** Contributors must start a server to get full coverage.

## Resolved questions (Phase 1)

| # | Question | Answer (2026-12-13) | Recorded in |
|---|---|---|---|
| Q1 | Confirm D-003? | Approved; tracks strictly separate | D-003 |
| Q2 | Datasets available? | Unconfirmed; do not assume; keep ready for later | D-017 |
| Q3 | Licence? | "All rights reserved, decision pending" | D-018 |
| Q4 | Docker/PostgreSQL verification? | User will run later; prepare instructions; mark unverifiable items | D-019 |
| Q5 | Viewer exports? | No; Admin and Analyst only | D-020 |
