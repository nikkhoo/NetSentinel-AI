# NetSentinel AI — Technical Design (Phase 1)

Status: **Draft for review** · Date: 2026-12-13 · Owner: engineering team

This is the master design document. Companion documents:

| Doc | Content |
|---|---|
| [01-architecture-overview.md](01-architecture-overview.md) | Layers, interfaces, data flow, deployment topology |
| [02-dependency-map.md](02-dependency-map.md) | Module and task dependency graphs |
| [03-database-design.md](03-database-design.md) | ER diagram, indexes, retention |
| [04-api-contracts.md](04-api-contracts.md) | REST conventions, endpoints, RBAC matrix |
| [../academic/experiment_methodology.md](../academic/experiment_methodology.md) | ML experiment protocol |
| [../../DECISIONS.md](../../DECISIONS.md) | Decision log (authoritative ADR record) |
| [../../ROADMAP.md](../../ROADMAP.md) | Phases, tasks, acceptance criteria |

> Nothing described here is implemented yet. Everything is a design or plan until
> `PROJECT_STATUS.md` says otherwise.

---

## 1. Scope and feasibility

**Goal.** A defensive, authorized-use NIDS platform: ingest PCAPs (live capture optional and
off by default) → assemble flows → extract features → detect (rules + ML) → store alerts →
present in a SOC-style dashboard, with a reproducible experiment framework for a paper.

**Feasibility verdict: feasible as an MVP, with three honest constraints.**

1. The scope is very large (11 UI pages, 8 API groups, 3 ML models, 2 datasets, Docker,
   docs, paper material). It is deliverable only through vertical slices and strict
   prioritisation (Section 9).
2. A central technical conflict exists between dataset features and our own flow extractor
   (C1 below). It shapes the whole ML design.
3. The current development sandbox cannot verify some Definition-of-Done items (Docker
   daemon, PostgreSQL server, Zeek, datasets). These must be verified elsewhere and are
   reported as *unverified* until they are.

## 2. Repository inspection

- Repository was **empty** at start (no files, no git history). Greenfield.
- Sandbox: Python 3.13, Node 22, Git 2.43, Docker CLI 29 (**daemon not reachable**), no Zeek, no `tcpdump`.
  *Correction (Phase 2, 2026-12-13):* a PostgreSQL 16 **server** is installed (binaries in `/usr/lib/postgresql/16/bin`, not on `PATH`); the original Phase 1 note "`psql` client only" was wrong. See D-022.
- Python libs (scapy, scikit-learn, xgboost, fastapi) not preinstalled; pip is expected to work.

## 3. Conflicts, gaps and resolutions

| ID | Issue | Resolution |
|---|---|---|
| C1 | **Feature mismatch.** CICIDS2017 CSVs use CICFlowMeter features (~78); UNSW-NB15 CSVs use Argus/Zeek-derived features (49). Our PCAP extractor will produce neither exactly. A model trained on native dataset columns cannot score our extracted flows. | Two tracks (D-003): **Benchmark track** (dataset-native features, for paper comparisons) and **Deployable track** (a *common schema* computable from both datasets' columns and from our extractor). Only the deployable track feeds production inference and cross-dataset experiments. |
| C2 | "Dashboard shows real data" + "no fabricated metrics" vs. datasets are not auto-downloaded, so a fresh install has no trained model. | App works rules-only out of the box (Rule 13). Demo traffic comes from a locally generated, **labelled synthetic PCAP**. Model panels show empty states until a model is trained. |
| C3 | Live capture needs `CAP_NET_RAW`/root and host networking; unsafe inside the default backend container. | Separate optional `collector` service behind a Compose profile, disabled by default (D-014). |
| C4 | Zeek not present; adds a heavy dependency. | Scapy-based flow assembler first; Zeek log adapter later as an optional input (D-004). |
| C5 | Two datasets, different label taxonomies. | Unified label taxonomy with dataset-native label preserved alongside (D-009). |
| C6 | Cross-dataset generalisation is impossible on native features. | Only on the common schema; documented as a limitation. |
| C7 | joblib/pickle model loading is arbitrary-code-execution if an artifact is tampered with. | SHA-256 registry check + trusted artifact directory (D-007). |
| C8 | "Experiments" API group vs. long-running training. | MVP: training via CLI (`make train`); API is read/import for experiments. A background-job trigger is optional, admin-only, deferred (D-005, D-010). |
| C9 | "Severity ≠ confidence". | Severity from an explicit, configurable policy table; confidence only gates alert creation (D-008). |
| C10 | Flow volume can reach millions of rows. | Retention job, indexed time/IP columns, optional monthly partitioning later (D-011). |
| C11 | Docker daemon unavailable here. | Compose files are written and statically linted; startup tests run in CI/other host. DoD item stays *unverified* until then. |
| C12 | Integration tests need a real PostgreSQL. | **Resolved in Phase 2 (D-022):** local server via `scripts/dev_postgres.sh`, Docker, or CI service; DB tests are skipped (never passed) when unavailable. No SQLite substitute. |
| C13 | LICENSE undecided (coursework vs. commercial). | Placeholder with "All rights reserved — decision pending"; **user decision needed**. |
| C14 | Suggested structure uses top-level `ml/` and `traffic/`, which are poor Python package names. | Dirs kept, installable packages named `netsentinel_ml` / `netsentinel_traffic` (D-002). |
| C15 | Prompt API groups omit user management and reports, but UI/Module I require them. | Added `/api/v1/users` and `/api/v1/reports`. |

## 4. Assumptions

- A1. Datasets are supplied by the user from official sources; license terms are checked by the user. The app never downloads them.
- A2. Single-node deployment; single backend process group; no HA in MVP.
- A3. Target runtime Python 3.12 (container), tested on 3.13 locally; Node 22 LTS.
- A4. IPv4 and IPv6 both stored (`inet`); Ethernet/IP/TCP/UDP/ICMP parsed, other protocols recorded as "other" with minimal fields.
- A5. First admin is created via a CLI bootstrap command; no default credentials.
- A6. Packet payloads are never stored.
- A7. Dataset sizes (CICIDS2017 is millions of flows) fit in memory on a 16 GB machine with dtype downcasting and a Parquet cache. To be measured.

## 5. Technology decisions (summary; details in DECISIONS.md)

| Area | Choice |
|---|---|
| Architecture | Modular monolith, strict one-way dependencies (D-001) |
| Backend | Python 3.12, FastAPI, Pydantic v2, SQLAlchemy 2.0, Alembic |
| DB | PostgreSQL 16 (D-011) |
| Auth | Argon2id (`argon2-cffi`), JWT access token (15 min) + rotating refresh token in httpOnly cookie, RBAC: admin/analyst/viewer (D-006) |
| Rate limiting | `slowapi` (in-memory; documented single-instance limitation) |
| Traffic | Scapy `PcapReader` streaming + own flow table; Zeek adapter later (D-004) |
| ML | scikit-learn (RF, IsolationForest), XGBoost, pandas, pyarrow, joblib |
| Jobs | DB-backed job rows + in-process worker pool; no Celery/Redis (D-005) |
| Frontend | React 18, TypeScript, Vite, Tailwind, Recharts, TanStack Query, React Router, Vitest + Testing Library (D-012) |
| Publication figures | matplotlib, from stored result JSON |
| Quality | pytest, ruff, mypy, pip-audit, npm audit, pre-commit |
| Deploy | Docker multi-stage images, Compose (dev + prod overrides), Caddy/nginx for frontend static |

## 6. Repository structure (final)

```
netsentinel-ai/
├── backend/            FastAPI app (api, core, models, schemas, services, repositories, security)
│   ├── app/  ├── alembic/  ├── tests/  └── requirements/
├── frontend/           React app (src/{components,pages,services,hooks,types}, tests/)
├── ml/                 installable package `netsentinel_ml`
│   └── netsentinel_ml/{datasets,preprocessing,features,models,training,evaluation,inference,experiments}
├── traffic/            installable package `netsentinel_traffic`
│   └── netsentinel_traffic/{collectors,parsers,adapters,flows}
├── configs/            experiment YAMLs, feature-schema versions, rules/*.yaml, severity policy
├── docs/{architecture,roadmap,academic,api,database,deployment,security,user-guide}
├── scripts/  docker/  tests/ (system tests)
├── data/  artifacts/   (gitignored: datasets, processed parquet, models, experiment outputs)
├── PROJECT_STATUS.md  ROADMAP.md  DECISIONS.md  EXPERIMENT_LOG.md
├── .env.example  .gitignore  docker-compose.yml  Makefile  README.md
```

Deviations from the suggested layout: `configs/` (externalised configuration, Rule 8),
`data/` + `artifacts/` (gitignored), installable package names (C14). The detection engine lives in
`backend/app/services/detection/` but depends only on interfaces from `netsentinel_ml` and
`netsentinel_traffic`.

## 7. Major technical risks

| ID | Risk | L | I | Mitigation |
|---|---|---|---|---|
| R1 | Feature mismatch (C1) makes deployable models weaker than benchmark numbers | H | H | Two tracks; report both honestly; never present benchmark numbers as live performance |
| R2 | Known quality problems in public IDS datasets (duplicates, label noise, flow-construction artefacts, inf/NaN values) inflate results | H | H | Dataset validation module (dupes, NaN/inf, class balance); dedupe before splitting; document findings; verify claims from literature before citing |
| R3 | Data leakage (random split on correlated flows, fitting scalers on all data, identifier features) | H | H | Fit-on-train-only pipelines; drop IP/timestamp/flow-id features; group/temporal splits; leakage unit tests |
| R4 | Extreme class imbalance (rare attacks) | H | M | class weights, per-class metrics, PR-AUC; no resampling of val/test |
| R5 | Scapy slow on large PCAPs | M | M | Streaming, bounded flow table with timeouts, benchmark early; dpkt fallback considered if needed |
| R6 | Flow-assembly fidelity (timeouts, FIN/RST handling, bidirectional direction) | M | M | Documented semantics, golden-PCAP tests with hand-computed expectations |
| R7 | Scope too large | H | H | Vertical slices; P0/P1/P2/P3 priorities; explicit deferral list |
| R8 | Unverifiable DoD items here (Docker, Postgres, Zeek) | H | M | Report as unverified; CI workflow; verification checklist |
| R9 | Model tampering / unsafe deserialisation | L | H | Hash pinning, trusted directory, no model upload via API |
| R10 | Live capture misuse | L | H | Off by default, admin-only, explicit interface authorisation record, audit log, banner in UI |
| R11 | Dataset licence/usage constraints | M | M | Document sources, require user to obtain data, no redistribution |
| R12 | In-memory rate limiter resets on restart / not shared across workers | M | L | Document; run single worker for MVP; Redis option in roadmap |

## 8. Out of scope for MVP (not implemented unless promoted)

Deep-learning models, distributed ingestion, multi-tenant, SIEM export (syslog/CEF),
TLS decryption, payload inspection, automated response/blocking, HA/clustering, SSO/OIDC, MFA.
Several are listed as future work in the roadmap; none may be documented as existing.

## 9. Initial implementation priorities

- **P0 (foundation + core value):** repo/tooling, DB schema + migrations, config, health checks, auth skeleton; dataset adapters + validation; preprocessing + common schema; RF/XGB/IF training + evaluation + experiment log; PCAP → flows → features → rules → alerts (works with no model).
- **P1:** REST API for alerts/traffic/models/datasets/experiments; RBAC; dashboard (Overview, Alerts, Alert Details, Traffic, Login); ML inference in detection engine.
- **P2:** remaining pages (Models, Datasets, Experiments, System, Users, Settings), reports/exports, audit logs, retention job.
- **P3:** live capture collector, Zeek adapter, background experiment trigger.

## 10. Phase gating

Each phase ends with: tests run, report of implemented vs remaining, doc updates, next tasks,
and the status of the four tracking files. A task is "done" only when its acceptance criteria
in `ROADMAP.md` are verified.
