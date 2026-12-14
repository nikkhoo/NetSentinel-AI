# Dependency Map

Status: **Design** · Date: 2026-12-13

## 1. Module dependency rules

Arrows mean "may import / call". Anything not drawn is forbidden. Enforced later by an
import-linter style test (task P2-T10).

```mermaid
flowchart TD
    FE["frontend"] -->|"HTTP only"| API["backend.api"]
    API --> SEC["backend.security"]
    API --> SCH["backend.schemas"]
    API --> SVC["backend.services"]
    SVC --> REPO["backend.repositories"]
    REPO --> MOD["backend.models (ORM)"]
    SVC --> DET["services.detection"]
    SVC --> ALR["services.alerts"]
    DET --> MLINF["netsentinel_ml.inference"]
    DET --> FEAT["netsentinel_ml.features"]
    SVC --> TRAF["netsentinel_traffic"]
    MLINF --> FEAT
    MLINF --> MODELS["netsentinel_ml.models"]
    EXP["netsentinel_ml.experiments"] --> TRAIN["netsentinel_ml.training"]
    TRAIN --> MODELS
    TRAIN --> PREP["netsentinel_ml.preprocessing"]
    TRAIN --> DS["netsentinel_ml.datasets"]
    EXP --> EVAL["netsentinel_ml.evaluation"]
    PREP --> FEAT
    DS --> FEAT
    FEAT --> TYPES["shared types: FlowRecord, FeatureSchema"]
    TRAF --> TYPES
```

Forbidden: `netsentinel_*` → `backend`; `repositories` → `services`; `api` → `repositories` directly;
`frontend` → anything but the REST API; `ml.training` → `ml.inference` (shared code goes through `features`/`models`).

## 2. Phase / task dependency graph

```mermaid
flowchart LR
    P1["P1 Design"] --> P2["P2 Foundation"]
    P2 --> P3["P3 ML pipeline"]
    P2 --> P4a["P4 PCAP + flows"]
    P3 --> P4b["P4 detection integration"]
    P4a --> P4b
    P2 --> P5a["P5 auth + API skeleton"]
    P4b --> P5b["P5 alerts + dashboard"]
    P5a --> P5b
    P3 --> P5b
    P5b --> P6["P6 integration + security"]
    P6 --> P7["P7 docs + academic"]
    P3 --> P7
```

Parallelisable after P2: ML pipeline (P3), PCAP/flow assembly (P4a), auth/API skeleton (P5a).

## 3. Critical path

`Foundation → common feature schema → flow assembler → detection engine → alert API → dashboard`.
The common feature schema (decision D-003) is the single highest-leverage dependency: it is used by
dataset adapters, the PCAP extractor, preprocessing, model training, inference and the API's
`/models/feature-schema` endpoint.

## 4. External dependency inventory (planned)

| Component | Needed by | Verified available in sandbox? |
|---|---|---|
| PostgreSQL 16 server | backend integration tests, runtime | **Yes** (installed locally; not on PATH; see D-022) |
| Docker daemon / Compose | deployment tests | **No** (CLI only) |
| Scapy | PCAP parsing | not installed; pip expected |
| scikit-learn, xgboost, pandas, pyarrow | ML | not installed; pip expected |
| FastAPI, SQLAlchemy, Alembic, psycopg | backend | **Installed** in `.venv` (Phase 2); argon2-cffi added in Phase 5 |
| Node 22 + npm | frontend | Yes (Node 22) |
| Zeek | optional adapter | **No** |
| CICIDS2017 / UNSW-NB15 data | benchmark experiments | **No** (user must supply) |
| mmdc (Mermaid CLI) | diagram validation | Yes |
