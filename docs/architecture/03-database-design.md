# Database Design

Status: **Design (no migrations exist yet)** · Date: 2026-12-13 · DB: PostgreSQL 16 · ORM: SQLAlchemy 2.0 · Migrations: Alembic

## 1. Conventions

- All timestamps `timestamptz`, stored and returned in **UTC**.
- Primary keys: `uuid` for user-facing/low-volume entities (users, alerts, experiments, models); `bigint identity` for high-volume (flows, audit logs, system events).
- Every FK has an explicit `ON DELETE` rule and an index.
- Enumerations as PostgreSQL `enum` or `text` + `CHECK` constraint (decide in Phase 2; `text`+`CHECK` preferred for easier migrations).
- E-mail is `text` with a unique index on `lower(email)` (no `citext` extension; D-021).
- Naming: `snake_case`, plural table names, `created_at`/`updated_at` on mutable tables.
- No raw packet payloads are stored anywhere.
- Flow feature vector stored as typed core columns **plus** a `features jsonb` tagged with `feature_schema_version`.

## 2. ER diagram

```mermaid
erDiagram
    ROLES ||--o{ USERS : has
    USERS ||--o{ REFRESH_TOKENS : owns
    USERS ||--o{ AUDIT_LOGS : performs
    USERS ||--o{ INGESTION_JOBS : submits
    USERS ||--o{ ALERT_ACTIVITY : writes
    NETWORK_INTERFACES ||--o{ INGESTION_JOBS : "source of live"
    INGESTION_JOBS ||--o{ TRAFFIC_FLOWS : produces
    TRAFFIC_FLOWS ||--o{ SECURITY_ALERTS : triggers
    INGESTION_JOBS ||--o{ SECURITY_ALERTS : "found in"
    SECURITY_ALERTS ||--o{ ALERT_ACTIVITY : history
    DETECTION_MODELS ||--o{ MODEL_VERSIONS : versions
    MODEL_VERSIONS ||--o{ SECURITY_ALERTS : "detected by"
    EXPERIMENTS ||--o| MODEL_VERSIONS : "produced"
    DATASETS ||--o{ EXPERIMENTS : "used in"

    ROLES {
        smallint id PK
        text name UK
        text description
    }
    USERS {
        uuid id PK
        text email "unique on lower(email)"
        text username "unique on lower(username); stored lower-case (D-030)"
        text password_hash
        smallint role_id FK
        boolean is_active
        int failed_login_count
        timestamptz locked_until
        timestamptz last_login_at
        boolean must_change_password "default false (migration 0002)"
        timestamptz created_at
        timestamptz updated_at
    }
    REFRESH_TOKENS {
        uuid id PK
        uuid user_id FK
        text token_hash UK
        uuid family_id
        timestamptz expires_at
        timestamptz revoked_at
        uuid replaced_by FK "self-reference, ON DELETE SET NULL (migration 0002)"
        text user_agent "untrusted, at most 1024 characters (migration 0002)"
        timestamptz created_at
    }
    NETWORK_INTERFACES {
        int id PK
        text name UK
        text description
        boolean capture_authorized
        uuid authorized_by FK
        timestamptz authorized_at
        text authorization_note
    }
    INGESTION_JOBS {
        uuid id PK
        text source_type "pcap or live"
        text original_filename
        text sha256
        bigint size_bytes
        text status "queued running completed failed cancelled"
        uuid submitted_by FK
        int interface_id FK
        bigint packets_total
        bigint packets_malformed
        bigint flows_total
        bigint flows_invalid
        text feature_schema_version
        uuid model_version_id FK "nullable"
        text error_message
        timestamptz created_at
        timestamptz started_at
        timestamptz finished_at
    }
    TRAFFIC_FLOWS {
        bigint id PK
        uuid ingestion_job_id FK
        timestamptz start_time
        timestamptz end_time
        double duration_s
        inet src_ip
        inet dst_ip
        int src_port
        int dst_port
        smallint protocol
        bigint fwd_packets
        bigint bwd_packets
        bigint fwd_bytes
        bigint bwd_bytes
        int tcp_flags_union
        boolean is_incomplete
        text feature_schema_version
        jsonb features
        text predicted_label "nullable"
    }
    SECURITY_ALERTS {
        uuid id PK
        bigint flow_id FK "nullable"
        uuid ingestion_job_id FK
        timestamptz detected_at
        text severity "informational low medium high critical"
        text status "new acknowledged investigating resolved false_positive"
        text detection_method "rule ml_classifier ml_anomaly"
        text rule_id "nullable"
        uuid model_version_id FK "nullable"
        text attack_category
        numeric confidence "nullable"
        double anomaly_score "nullable"
        int occurrence_count
        text title
        text summary
        jsonb evidence
        uuid acknowledged_by FK
        timestamptz acknowledged_at
        uuid assigned_to FK
        timestamptz created_at
        timestamptz updated_at
    }
    ALERT_ACTIVITY {
        bigint id PK
        uuid alert_id FK
        uuid actor_id FK
        text action
        text from_status
        text to_status
        text comment
        timestamptz created_at
    }
    DETECTION_MODELS {
        uuid id PK
        text name UK
        text algorithm "random_forest xgboost isolation_forest"
        text task "binary multiclass anomaly"
        text description
    }
    MODEL_VERSIONS {
        uuid id PK
        uuid detection_model_id FK
        text version
        text status "candidate active retired"
        text artifact_path
        text artifact_sha256
        text preprocessor_path
        text preprocessor_sha256
        text feature_schema_version
        jsonb hyperparameters
        uuid experiment_id FK
        timestamptz trained_at
        timestamptz activated_at
        uuid activated_by FK
    }
    DATASETS {
        uuid id PK
        text name
        text version
        text source_url
        text license_note
        text local_path
        text content_sha256
        bigint row_count
        text status "registered validated invalid"
        jsonb statistics
        uuid registered_by FK
        timestamptz created_at
    }
    EXPERIMENTS {
        uuid id PK
        text code UK "EXP-001"
        uuid dataset_id FK
        text feature_track "benchmark or deployable"
        text split_strategy
        int random_seed
        jsonb feature_config
        jsonb preprocessing_config
        text algorithm
        jsonb hyperparameters
        text status "planned running completed failed"
        jsonb metrics
        jsonb curves
        double train_time_s
        double inference_latency_ms
        bigint peak_memory_bytes
        int n_train
        int n_val
        int n_test
        text git_commit
        text notes
        timestamptz started_at
        timestamptz finished_at
    }
    SYSTEM_EVENTS {
        bigint id PK
        text level
        text component
        text message
        jsonb details
        timestamptz created_at
    }
    AUDIT_LOGS {
        bigint id PK
        uuid actor_id FK "nullable"
        text action
        text resource_type
        text resource_id
        text outcome
        inet client_ip
        text user_agent
        jsonb details
        timestamptz created_at
    }
    APP_SETTINGS {
        text key PK
        jsonb value
        uuid updated_by FK
        timestamptz updated_at
    }
```

## 3. Indexes (initial)

| Table | Index | Purpose |
|---|---|---|
| users | unique `lower(email)`, unique `lower(username)` (and the older unique `username`) | login, case-insensitive uniqueness (D-030) |
| refresh_tokens | unique `token_hash`; `(user_id)`; `(family_id)`; `(expires_at)`; `(replaced_by)` | rotation, reuse detection, cleanup |
| traffic_flows | `(start_time DESC)`; `(src_ip, start_time)`; `(dst_ip, start_time)`; `(ingestion_job_id)`; `(protocol, dst_port)` | time ranges, IP search, per-job drill-down |
| security_alerts | `(status, severity, detected_at DESC)`; `(detected_at DESC)`; `(attack_category)`; `(flow_id)`; `(model_version_id)`; partial `WHERE status IN ('new','acknowledged','investigating')` for "active alerts" | dashboard and list filters |
| alert_activity | `(alert_id, created_at)` | history |
| audit_logs | `(created_at DESC)`; `(actor_id, created_at)`; `(action)` | review |
| system_events | `(created_at DESC)`; `(level, created_at)` | monitoring page |
| experiments | unique `code`; `(dataset_id)`; `(algorithm)` | comparison |
| model_versions | `(detection_model_id, status)`; partial unique on `status='active'` per task | one active model per task |

Index set will be validated with `EXPLAIN` on realistic data volumes in Phase 6; additions or removals recorded in DECISIONS.md.

## 4. Constraints worth noting

- `CHECK (src_port BETWEEN 0 AND 65535)` etc.; `CHECK (end_time >= start_time)`.
- `security_alerts.confidence` between 0 and 1 when not null; at least one of `rule_id` / `model_version_id` not null.
- Only one `model_versions` row `active` per task (partial unique index).
- Audit logs: application role gets `INSERT, SELECT` only (no UPDATE/DELETE) — set up by migration; documented as hardening, verified in Phase 6.
- Passwords: only Argon2id hash strings; never logged.

## 5. Retention

| Data | Default retention | Mechanism |
|---|---|---|
| traffic_flows | 30 days (configurable) | scheduled in-process cleanup job; alerts keep `evidence` snapshot so they stay self-contained after flow deletion (hence `flow_id` is `ON DELETE SET NULL`) |
| security_alerts | 365 days | cleanup job |
| audit_logs | 365 days minimum | cleanup job (admin-configurable, floor enforced) |
| system_events | 90 days | cleanup job |
| refresh_tokens | until expiry + 7 days | cleanup job |

Defaults are placeholders pending user input; stored in `app_settings`. If flow volume warrants it, `traffic_flows` is converted to monthly range partitioning on `start_time` (decision to be logged when the threshold is measured, not assumed).

## 6. Migration policy

- Alembic only; no `create_all` in production paths.
- One migration per logical change, reversible where feasible, tested by `upgrade head` → `downgrade base` → `upgrade head` in CI.
- Seed data (roles) in migrations; no default users.
