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
- **Reaffirmed 2026-12-19:** the user confirmed the placeholder and rejected MIT. The `LICENSE` file on `main` had been corrupted by a merge (conflict markers plus a GitHub-generated MIT text); it is restored to the placeholder on review branch `review/phase3-backend-core-plan` (**not yet merged to `main`**).

## D-019 — Docker and PostgreSQL verification: prepared here, final run by the user
- **Date:** 2026-12-13 · **Status:** Accepted (user answer to Q4)
- **Decision:** Provide Compose files, CI workflow and a step-by-step verification guide (`docs/deployment/verification.md`) the user runs on their machine. Anything not executed here is labelled **UNVERIFIED** in docs and status files. A Docker-related task is only checked when its acceptance criteria were actually run.
- **Consequences:** `P2-T7b` (compose startup) stays open until the user reports a run.

## D-020 — Export permissions: Admin and Analyst only
- **Date:** 2026-12-13 · **Status:** Accepted (user answer to Q5)
- **Decision:** Viewers cannot export or generate reports. Applies to all CSV/JSON export and `/reports` endpoints. Matches the RBAC matrix in `docs/architecture/04-api-contracts.md`.
- **Consequences:** Authorization tests (P5-T2) must assert 403 for viewers on every export route.

## D-021 — Synchronous SQLAlchemy 2.0 with psycopg 3; case-insensitive e-mail via functional index
- **Date:** 2026-12-13 · **Status:** **Accepted (user, 2026-12-22)** · **Implementation checked:** yes (migration + constraint tests passed on PostgreSQL 16, 2026-12-13)
- **Acceptance note (2026-12-22):** accepted on review of this text against the code (`app/core/database.py`, migration 0001): the substance is unchanged and still matches the implementation. BC-T4 builds on it.
- **Context:** D-011 fixed PostgreSQL/SQLAlchemy/Alembic but not sync vs async, the driver, or how to get case-insensitive e-mail uniqueness. The ER draft assumed the `citext` extension.
- **Decision:** Synchronous engine/sessions (FastAPI runs sync endpoints in a thread pool) with `psycopg[binary]` v3. E-mail stays `text` with a unique index on `lower(email)`; no extension is needed. `DATABASE_URL` may be written `postgresql://...` and is normalised to the psycopg 3 driver. Enums are `text` + `CHECK` constraints; constraint names follow a fixed naming convention.
- **Alternatives:** async SQLAlchemy + asyncpg; `citext` extension.
- **Reason:** Simpler code and testing; CPU-bound ingestion work runs in workers anyway (D-005); avoids requiring extension privileges.
- **Consequences:** Request handlers must stay short; long work goes to jobs. `docs/architecture/03-database-design.md` updated (`email` is `text`).
- **Disadvantages:** Thread-pool concurrency ceiling per process; revisit if API latency under load demands async.

## D-022 — Database test strategy (resolves risk C12)
- **Date:** 2026-12-13 · **Status:** **Accepted (user, 2026-12-22)** · **Implementation checked:** yes (33 backend+tooling tests incl. 6 DB tests passed against a local PostgreSQL 16)
- **Acceptance note (2026-12-22):** accepted after checking the text against `backend/tests/conftest.py` (`db` marker, `TEST_DATABASE_URL`, a fresh database per test, skip when unset) and `.github/workflows/ci.yml` (PostgreSQL 16 service container and the step that fails if DB tests were skipped). The substance is unchanged.
- **Context:** Integration tests need a real PostgreSQL (D-011). Correction to Phase 1: the sandbox **does** have a PostgreSQL 16 server installed (binaries under `/usr/lib/postgresql/16/bin`, not on `PATH`); the Phase 1 note "no server found" was wrong.
- **Decision:** DB tests are marked `db`, read `TEST_DATABASE_URL`, create a fresh database per test and drop it afterwards. If the variable is unset they are **skipped, never passed**. Sources of a server: `scripts/dev_postgres.sh` (throwaway local cluster in `.local/`), a Docker container, or the CI service container. CI fails if DB tests are skipped. No SQLite substitute.
- **Alternatives:** SQLite for tests; testcontainers; mocking.
- **Reason:** Prevents dialect drift (JSONB, inet, partial indexes) while keeping the default `pytest` run dependency-free.
- **Consequences:** A plain `make test` without a server reports skips; the status files must state skip counts.
- **Disadvantages:** Contributors must start a server to get full coverage.

## D-023 — Execution order: backend core (Phase 3) before the ML pipeline
- **Date:** 2026-12-19 · **Status:** Accepted (explicit user approval, 2026-12-19) · **Implementation:** none (execution order only)
- **Context:** The roadmap's original Phase 3 is the ML pipeline and its backend work sat in Phase 5. The user directed that "Phase 3" is now backend core (auth, RBAC, users, alerts, dashboard) and that ML/PCAP work must not start in it. Datasets are still unavailable (D-017), so the ML pipeline cannot produce real results yet anyway.
- **Decision:** Execute a new **Phase 3 (BC)** with task IDs `BC-T1…BC-T15` (plan: `docs/roadmap/phase3-backend-core-plan.md`). The original ML phase is relabelled **Phase 3-ML** and keeps its `P3-T*` IDs; original `P5-T1…T4, T6, T8, T9` are marked as moved to BC tasks. Other phases keep their numbers.
- **Alternatives:** Renumber every later phase (breaks references in DECISIONS/EXPERIMENT_LOG/docs); keep backend in Phase 5 (contradicts directive).
- **Reason:** Least disruptive way to honour the directive while keeping every historical ID valid.
- **Consequences:** Two things are called "Phase 3" in conversation; the ROADMAP headings disambiguate (BC vs ML). Dashboard UI (P5-T10…T14) now follows a finished backend.
- **Disadvantages:** Slightly irregular numbering.
- **Order confirmed by the user:** backend core first, followed by the ML phase.

## D-024 — Authentication token, cookie and CSRF details
- **Date:** 2026-12-19 · **Status:** **Accepted with modification (user, 2026-12-19)** · **Implementation:** BC-T1 settings only (`COOKIE_SECURE`, token and lockout settings); token, cookie and CSRF logic not yet implemented (refines D-006)
- **User modification:** the token and cookie design is kept, but authentication **must not be exposed to public users over plain HTTP**. HTTPS must be deployed and verified before production authentication is enabled. Documented in `docs/deployment/cookies-and-https.md`.
- **Revision note (2026-12-19, after user review):** the first draft defaulted `Secure` cookies to on in production. The only verified deployment is nginx on port 8080 over **plain HTTP**, so the default is now **off in every environment** (below).
- **Context:** D-006 fixed the overall scheme; implementation choices remain.
- **Decision:** PyJWT HS256 signed with `SECRET_KEY`, algorithm pinned, required claims `sub, iat, exp, jti, iss, aud`; the token carries **only the user id** and the user and role are loaded from the database on every request, so deactivation and role changes apply immediately. Refresh token = 256-bit random value, stored as SHA-256, rotated on each use, reuse revokes the family. Cookie `ns_refresh`: `HttpOnly`, `SameSite=Strict`, `Path=/api/v1/auth`, and `Secure` controlled by `COOKIE_SECURE`, which **defaults to `false` in every environment** because the only verified deployment is plain HTTP. **HTTPS must be deployed and verified before `COOKIE_SECURE=true` is set in production** (a `Secure` cookie is dropped by browsers over HTTP, which would silently break session refresh). While it is `false` and `ENVIRONMENT=production`, the backend logs a startup WARNING. CSRF guard on refresh: required custom header `X-Requested-With: netsentinel` plus an `Origin` check against the CORS allow-list. Generic 401 for every login failure; lockout after 5 failures for 15 minutes (configurable); password policy: 12–128 characters, no username/e-mail inside.
- **Alternatives:** role claim inside the JWT (stale up to 15 min); python-jose (past CVEs); Redis-backed sessions; double-submit CSRF token.
- **Reason:** Immediate revocation, small dependency surface, no extra service.
- **Consequences:** One extra DB read per request; access tokens stay valid until expiry after logout (≤ 15 min, documented); over plain HTTP the login password, access token and refresh cookie travel **unencrypted**, so the current deployment is only acceptable on a trusted network or VPN until HTTPS is verified; this limitation is documented in `docs/deployment/cookies-and-https.md` (BC-T1) and the security docs (BC-T15).
- **Disadvantages:** Concurrent refresh calls from the SPA can trigger reuse detection (frontend must single-flight); in-memory rate limiting is per process.

## D-025 — Alerts schema amendments to the Phase 1 design
- **Date:** 2026-12-19 · **Status:** **Accepted (user, 2026-12-19)** · **Implementation:** none yet (BC-T10)
- **Context:** The audit found that the alert design references tables that do not exist yet (`traffic_flows`, `ingestion_jobs`, `model_versions`), lacks IP columns that the API filters on, and cannot sort severity correctly as text.
- **Decision:** `security_alerts` gets denormalised `src_ip, dst_ip (inet), src_port, dst_port, protocol`, a generated `severity_rank smallint`, `data_origin` (`ingested|demo`), and **un-constrained** nullable link columns `flow_id, ingestion_job_id, model_version_id`; the FK constraints are added by the migrations that create those tables. `alert_activity` as designed. Dashboard `data_origin` becomes `none|ingested|demo|mixed`.
- **Alternatives:** create stub parent tables now; rely on `evidence` JSONB only; omit link columns until later.
- **Reason:** Keeps alerts self-contained after flow retention, filterable by IP, correctly ordered, and avoids stub tables.
- **Consequences:** `docs/architecture/03-database-design.md` and `04-api-contracts.md` must be amended when implemented (BC-T15).
- **Disadvantages:** Temporary lack of referential integrity on link columns.

## D-026 — Backend image uses the system trust store (observed change)
- **Date:** 2026-12-19 · **Status:** **Proposed (kept Proposed by the user, 2026-12-19; the trust-store change must not be removed or modified until its reason is confirmed)** (records a change already in the repo, commit `c9b7128`, 2026-12-15, "improve backend SSL certificate handling") · **Implementation checked:** yes, CI image build succeeded in GitHub Actions run 49521776835
- **Decision (as found):** `docker/backend.Dockerfile` installs `ca-certificates` via apt and runs `pip install --use-feature=truststore`.
- **Reason (inferred from the commit message, not confirmed):** package installation behind a TLS-intercepting proxy or custom CA.
- **Consequences:** The image build uses the OS CA store; one extra apt layer. **Disadvantage:** `truststore` is a pip feature flag and could change in a future pip release.
- **Open:** the author should confirm the reason and whether the apt layer must remain.

## D-027 — RBAC through explicit permissions and a route-table test
- **Date:** 2026-12-19 · **Status:** **Accepted (user, 2026-12-19)** · **Implementation:** none yet (BC-T6, BC-T12) (implements the accepted D-020)
- **Decision:** Roles map to permission strings (`alerts:read`, `alerts:write`, `data:export`, `users:manage`, `system:admin`, …) in one module; routes declare the permission. `data:export` is held by admin and analyst only. A test introspects every registered route and fails if a non-public route has no auth dependency; a table-driven test asserts the role × endpoint matrix, including viewer → 403 on export with an audited `denied` row.
- **Alternatives:** role checks inline in routes; a third-party RBAC library.
- **Reason:** Single auditable source of truth; makes accidental public routes a test failure.
- **Disadvantages:** Slightly more boilerplate than inline checks.

## D-028 — Client IP and reverse-proxy trust
- **Date:** 2026-12-19 · **Status:** **Accepted (user, 2026-12-19), subject to verification of the trusted-proxy CIDRs on the actual Ubuntu deployment** · **Implementation:** setting `TRUSTED_PROXY_CIDRS` (BC-T1); client-IP resolution from `X-Forwarded-For` for trusted peers, in-process tests only (BC-T2, merged as `3f6a8ac`); Uvicorn `--proxy-headers` and the allow-list are BC-T15 (not implemented) · **Not verified on the real deployment; the Uvicorn interaction is an open design question (BC-T15): Uvicorn rewrites the ASGI peer from `X-Forwarded-For` before BC-T2's trust check, so one trust boundary must be chosen. The decision text below is unchanged.**
- **Context:** Behind nginx all requests appear to come from the proxy; the backend is started without `--proxy-headers`. Rate limiting and audit logs need the real client address.
- **Decision:** Honour `X-Forwarded-For` only when the direct peer is inside `TRUSTED_PROXY_CIDRS` (empty by default); the Compose deployment sets it to the Compose network and uvicorn is started with `--proxy-headers` and a matching allow-list.
- **Alternatives:** trust the header always (spoofable, defeats rate limits); ignore it (all users share one bucket).
- **Consequences:** Must be documented and verified on the server; wrong CIDR silently degrades to proxy IPs.
- **Disadvantages:** One more setting to get right.

## D-029 — No endpoints without a real data source
- **Date:** 2026-12-19 · **Status:** **Accepted (user, 2026-12-19)** · **Implementation:** none yet (BC-T13, BC-T14) (applies the standing rule "never fake functionality / never display fabricated metrics")
- **Decision:** In Phase 3 (BC) dashboard and system routes that depend on flows, models, datasets or experiments are **not registered** (404) until those exist. Endpoints that are real but contain one unavailable field return `null` with an `available` flag rather than `0`. A clearly labelled demo seeder (`data_origin="demo"`, refuses to run in production) is optional (BC-T14).
- **Alternatives:** stub endpoints returning zeros or sample numbers.
- **Reason:** A zero looks like a measurement; a missing route is honest.
- **Disadvantages:** The future frontend must tolerate absent endpoints and `null` fields (it needs empty states anyway).

## D-030 — BC-T4 auth data layer: username case rule, token chain, counters, transactions
- **Date:** 2026-12-22 · **Status:** **Accepted (user, 2026-12-22)** · **Implementation:** BC-T4 (migration `0002`, `app/repositories/users.py`, `app/repositories/refresh_tokens.py`); refines D-021 and D-024
- **Context:** The BC-T4 planning review found that the schema allows `Admin` and `admin` as different users while the plan asked for case-insensitive username lookup, that `replaced_by` had no constraint, that lockout counters and token rotation need atomic operations, and that the transaction convention was unwritten.
- **Decision:**
  1. **Usernames are case-insensitive.** They are normalised (NFC, lower case) on write, looked up with PostgreSQL `lower(username) = lower(:value)`, and protected by a unique index on `lower(username)`. Migration `0002` checks existing rows first and **aborts with an explicit error if two usernames collide when lower-cased**; it never merges or renames accounts to resolve a collision.
  2. `refresh_tokens.replaced_by` is a **self-referencing foreign key** to `refresh_tokens.id` with `ON DELETE SET NULL`.
  3. BC-T4 provides **atomic repository operations** to increment `failed_login_count` and to reset it. **Lockout policy and behaviour stay in BC-T7.**
  4. **Repositories flush but never commit; services own commits.** The BC-T5 audit writer keeps its own short transaction (F12) so that failures and denials persist even when the business transaction rolls back.
  5. `refresh_tokens.user_agent` is untrusted client input, limited to **1024 characters** (control characters removed and the value truncated before storage, plus a database CHECK constraint).
  6. **Refresh-token rotation is atomic:** the old token is revoked with a single `UPDATE … WHERE revoked_at IS NULL` (also requiring it to be unexpired), so of two concurrent rotations only one succeeds. A second concurrent attempt is reported as reuse; revoking the family on reuse is BC-T7 policy. **Clarification (2026-12-23, from the review of PR #7):** rotation is also **all or nothing when it fails**: the claim, the successor insert and the `replaced_by` link run inside one savepoint owned by `rotate()`, so an exception undoes the whole rotation even if the caller catches it and commits; `rotate()` never commits or rolls back the caller's own transaction.
- **Alternatives:** case-sensitive usernames; merging colliding accounts automatically; application-level locking for rotation.
- **Reason:** Prevents look-alike account impersonation, makes rotation race-free without application locks, and keeps policy out of the data layer.
- **Consequences:** Migration `0002` can fail on a database that already has colliding usernames; an operator must resolve them by hand. Lower-casing happens in Python on write and in PostgreSQL on comparison; username character restrictions (to rule out locale-dependent case folding) are for BC-T9 validation.
- **Disadvantages:** The older case-sensitive `uq_users_username` constraint is kept, so the stricter index duplicates it; removing it is left for later.

## Resolved questions (Phase 1)

| # | Question | Answer (2026-12-13) | Recorded in |
|---|---|---|---|
| Q1 | Confirm D-003? | Approved; tracks strictly separate | D-003 |
| Q2 | Datasets available? | Unconfirmed; do not assume; keep ready for later | D-017 |
| Q3 | Licence? | "All rights reserved, decision pending" | D-018 |
| Q4 | Docker/PostgreSQL verification? | User will run later; prepare instructions; mark unverifiable items | D-019 |
| Q5 | Viewer exports? | No; Admin and Analyst only | D-020 |

## Resolved questions (Phase 3 planning, 2026-12-19)

| Question | Answer | Recorded in |
|---|---|---|
| Licence file: placeholder or MIT? | Placeholder "All rights reserved - licence decision pending"; MIT rejected | D-018 (reaffirmed) |
| Backend-core-first order? | Approved; ML phase follows | D-023 (Accepted) |
| How is the server reached? | nginx on port 8080 over **HTTP** is the verified deployment; HTTPS is **not yet verified** | D-024 (revised) |
| D-024 | Approved with modification: no public authentication over plain HTTP; HTTPS verified before production auth | D-024 (Accepted with modification) |
| D-025, D-027, D-029 | Approved | Accepted |
| D-026 | Keep Proposed; do not touch the trust-store change; reason unconfirmed | stays Proposed |
| D-028 | Approved, subject to verifying trusted proxy CIDRs on the Ubuntu deployment | Accepted (verification pending) |
| BC-T1 | Approved exactly as in `docs/roadmap/bc-t1-change-preview.md` | implemented on the review branch |

## Resolved questions (BC-T4 planning, 2026-12-22)

| Question | Answer | Recorded in |
|---|---|---|
| D-021 and D-022 status? | Accept if the text matches the architecture and the approved PostgreSQL test strategy; substance unchanged | D-021, D-022 (Accepted) |
| Username case rule? | Case-insensitive: lower-case on write, `lower()` comparison, unique `lower(username)`; explicit collision handling | D-030 |
| `replaced_by`? | Self-FK to `refresh_tokens.id`, `ON DELETE SET NULL` | D-030 |
| Lockout counters? | Atomic increment and reset in BC-T4; policy in BC-T7 | D-030 |
| Transactions? | Repositories flush only; services commit; BC-T5 audit writer keeps its own transaction | D-030 |
| `user_agent`? | Maximum 1024 characters, untrusted | D-030 |
| Rotation safety? | Atomic `revoked_at IS NULL` update with a two-connection concurrency test | D-030 |
