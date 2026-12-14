# Architecture Overview

Status: **Design (not implemented)** · Date: 2026-12-13

## 1. Style

Modular monolith. One deployable backend process group; nine logical layers with
**one-way dependencies**. Libraries (`netsentinel_ml`, `netsentinel_traffic`) never import the
backend, so they can be run from the CLI (training, experiments) and later extracted into services.

## 2. Layers

| # | Layer | Package / location | Responsibility | Depends on |
|---|---|---|---|---|
| 1 | Traffic Collection | `traffic/netsentinel_traffic` (collectors, parsers, flows) | PCAP/live packets → `FlowRecord` | – |
| 2 | Feature Extraction | `ml/netsentinel_ml/features`, `preprocessing` | `FlowRecord`/dataset rows → versioned feature frame | 1 (types only) |
| 3 | Machine Learning | `ml/netsentinel_ml/{models,training,evaluation,inference,datasets,experiments}` | Train, evaluate, persist, load, predict | 2 |
| 4 | Detection Engine | `backend/app/services/detection` | Run rules + ML on features, emit `Detection` objects | 2, 3 |
| 5 | Alert Management | `backend/app/services/alerts` | Severity policy, dedup, lifecycle, persistence | 4, 7 |
| 6 | Backend API | `backend/app/api`, `schemas`, `security` | HTTP, auth, RBAC, validation | 5, 7, services |
| 7 | Database | `backend/app/models`, `repositories`, `alembic` | Persistence | – |
| 8 | Frontend | `frontend/` | SOC dashboard | 6 (HTTP only) |
| 9 | Experimentation | `ml/netsentinel_ml/experiments` + `configs/experiments` | Reproducible runs, result JSON, figures | 2, 3 |

```mermaid
flowchart TB
    subgraph Client
        FE["Frontend (React SPA)"]
    end
    subgraph Backend["Backend (FastAPI)"]
        API["API layer: routers, schemas, auth, RBAC"]
        SVC["Services: ingestion, detection, alerts, reports"]
        REPO["Repositories (SQLAlchemy)"]
    end
    subgraph Libs["Installable libraries"]
        TRAF["netsentinel_traffic: parsers, flow assembler"]
        ML["netsentinel_ml: features, models, inference, experiments"]
    end
    DB[("PostgreSQL")]
    ART[("artifacts/ models, preprocessors, results")]
    DATA[("data/ datasets, gitignored")]
    FE -->|"HTTPS JSON"| API
    API --> SVC
    SVC --> REPO --> DB
    SVC --> TRAF
    SVC --> ML
    ML --> ART
    ML --> DATA
    CLI["CLI: make train, make experiment"] --> ML
```

## 3. Core interfaces (design sketch)

Defined as `typing.Protocol` classes so implementations can be swapped and tested in isolation.

```python
# netsentinel_traffic
class FlowSource(Protocol):
    def flows(self) -> Iterator[FlowRecord]: ...  # PcapFlowSource, (later) ZeekLogSource, LiveSource


# netsentinel_ml.features
class FeatureExtractor(Protocol):
    schema_version: str

    def transform(self, flows: Iterable[FlowRecord]) -> FeatureFrame: ...


# netsentinel_ml.datasets
class DatasetAdapter(Protocol):
    name: str

    def load(self, path: Path) -> RawDataset: ...
    def validate(self, ds: RawDataset) -> ValidationReport: ...
    def to_common_schema(self, ds: RawDataset) -> LabeledFrame: ...  # deployable track
    def to_native_features(self, ds: RawDataset) -> LabeledFrame: ...  # benchmark track


# netsentinel_ml.models
class Detector(Protocol):  # RF, XGB, IsolationForest wrappers
    kind: Literal["classifier", "anomaly"]

    def fit(self, X, y=None) -> None: ...
    def predict_proba(self, X) -> np.ndarray: ...  # or anomaly_score for IF
    def save(self, dir: Path) -> ModelManifest: ...
    @classmethod
    def load(cls, dir: Path, expected_sha256: str) -> "Detector": ...


# backend detection engine
class DetectionStage(Protocol):  # RuleStage, MLClassifierStage, AnomalyStage
    def run(self, batch: FeatureFrame) -> list[Detection]: ...


class AlertSink(Protocol):
    def emit(self, detections: Sequence[Detection]) -> list[Alert]: ...
```

## 4. Offline detection data flow

```mermaid
sequenceDiagram
    actor Analyst
    participant FE as Frontend
    participant API as FastAPI
    participant Job as Ingestion worker
    participant TR as traffic lib
    participant FX as feature extractor
    participant DET as detection engine
    participant DB as PostgreSQL
    Analyst->>FE: Upload PCAP
    FE->>API: POST /traffic/ingestions (multipart)
    API->>API: validate size, magic bytes, role
    API->>DB: insert ingestion_job (queued), audit log
    API-->>FE: 202 Accepted + job id
    Job->>DB: claim job (running)
    Job->>TR: stream packets, assemble flows
    TR-->>Job: FlowRecord batches (malformed counted, not fatal)
    Job->>FX: transform batch (schema vX)
    FX-->>Job: FeatureFrame
    Job->>DET: rules + active ML model(s)
    DET-->>Job: Detections
    Job->>DB: insert flows, alerts (severity policy applied)
    Job->>DB: job complete + counts
    FE->>API: poll GET /traffic/ingestions/{id}
```

If no ML model is active, the ML stages are skipped and the job records that fact; rules still run.

## 5. Training / experiment data flow (offline CLI)

```mermaid
flowchart LR
    CFG["configs/experiments/*.yaml"] --> RUN["experiment runner"]
    RAW["data/ raw dataset (user supplied)"] --> AD["DatasetAdapter: load + validate"]
    AD --> DEDUP["dedupe, drop identifiers"]
    DEDUP --> SPLIT["split: train / val / test"]
    SPLIT --> PRE["fit preprocessing on TRAIN only"]
    PRE --> FIT["fit model (seeded)"]
    FIT --> EVAL["evaluate on val, then test once"]
    EVAL --> OUT["artifacts/experiments/EXP-xxx/ result.json, curves, figures"]
    OUT --> LOG["append to EXPERIMENT_LOG.md (generated)"]
    OUT -.->|"import"| DB[("PostgreSQL experiments table")]
    FIT --> REG["model artifact + manifest + SHA-256"]
```

Experiment log entries are generated from `result.json` so numbers are never hand-typed.

## 6. Detection and alert policy

- **Stages:** (1) rule stage (YAML rules, stateful windows e.g. distinct-dst-port count), (2) ML classifier stage (RF/XGB, selectable), (3) anomaly stage (Isolation Forest).
- **Confidence gate:** ML alerts are created only if score ≥ configurable threshold (default set from validation data, not guessed).
- **Severity** comes from `configs/severity_policy.yaml`: base severity per attack category, +1 level when two independent methods agree, capped by category maximum; anomaly-only detections with unknown category default to *Informational/Low*. Confidence **never** maps directly to severity. The policy is a heuristic and is documented as such.
- **Dedup:** same (src, dst, category, method) within a time window increments a counter on the existing open alert.
- **Lifecycle:** `new → acknowledged → investigating → resolved | false_positive`; every transition writes `alert_activity` and an audit log row.

## 7. Runtime topology

```mermaid
flowchart LR
    U["Browser"] --> NG["frontend container: static files + reverse proxy"]
    NG -->|"/api"| BE["backend container: FastAPI + in-process worker"]
    BE --> PG[("postgres: named volume")]
    BE --- AV[("artifacts volume")]
    COL["collector container (profile: live, disabled by default, CAP_NET_RAW)"] -->|"authenticated API calls"| BE
```

- Backend container has **no** raw-socket capability. Live capture is a separate opt-in service.
- Health: `/api/v1/system/health` (liveness), `/api/v1/system/ready` (DB reachable, migrations at head).
- Config: environment variables via Pydantic Settings; `.env.example` documents all; no secrets in images.

## 8. Security architecture (summary; full doc in Phase 6/7)

- Argon2id hashes; lockout/backoff + rate limit on login; generic auth errors.
- Short-lived access JWT (kept in memory in the SPA); rotating refresh token, stored hashed server-side, httpOnly+Secure+SameSite=Strict cookie; refresh endpoint CSRF-guarded.
- RBAC enforced by FastAPI dependencies, not by UI hiding.
- Strict CORS allow-list; security headers; request size limits; upload validation (extension + magic bytes + size cap); files saved under random names outside web root.
- SQL via SQLAlchemy parameters only; Pydantic validation at the edge.
- Append-only audit log for auth events, role changes, alert status changes, model activation, exports, live-capture control.
- Model artifacts verified by SHA-256 before load; no model upload endpoint.
- Dependency scanning (`pip-audit`, `npm audit`) in CI/Makefile.
- Documented limitations: single-node, in-memory rate limiter, no MFA, no TLS termination inside the app (reverse proxy responsibility).
