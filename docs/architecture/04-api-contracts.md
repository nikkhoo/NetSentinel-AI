# API Contracts

Status: **Design (no endpoints exist yet)** · Date: 2026-12-13 · Base path: `/api/v1`

The generated OpenAPI document (served at `/api/v1/openapi.json`, UI at `/api/v1/docs`; docs UI
disabled in production unless explicitly enabled) becomes the source of truth once implemented;
this file is the contract we build against.

## 1. Conventions

- JSON, UTF-8, ISO-8601 UTC timestamps (`2026-12-13T08:30:00Z`).
- Auth: `Authorization: Bearer <access_token>`; refresh token via httpOnly cookie.
- Versioning in path; breaking changes → `/api/v2`.
- **Pagination:** list endpoints take `page` (≥1) and `page_size` (1–200, default 50) and return `{ "items": [], "total": n, "page": 1, "page_size": 50 }`. `GET /traffic/flows` additionally supports keyset `cursor` for large tables.
- **Filtering/sorting:** explicit query params (e.g. `severity=high&severity=critical&status=new&from=...&to=...&q=10.0.0.5&sort=-detected_at`); unknown params rejected with 422.
- **Errors:** RFC 7807 `application/problem+json`:
  ```json
  {"type": "about:blank", "title": "Validation error", "status": 422,
   "detail": "page_size must be <= 200", "instance": "/api/v1/alerts", "request_id": "..."}
  ```
  Internal errors never leak stack traces; `request_id` correlates with structured logs.
- **Rate limits:** `/auth/login` and `/auth/refresh` strict (default 5/min per IP+username); uploads and exports moderate; `429` with `Retry-After`.
- **Idempotency/concurrency:** state-changing alert endpoints take the expected current `status` optionally to avoid lost updates (409 on mismatch).

## 2. RBAC matrix

Roles: `admin` (everything), `analyst` (operate alerts/traffic, read the rest), `viewer` (read-only).

| Capability | viewer | analyst | admin |
|---|:--:|:--:|:--:|
| Read dashboard, alerts, flows, models, datasets, experiments | ✔ | ✔ | ✔ |
| Acknowledge / change status / comment on alerts | ✖ | ✔ | ✔ |
| Upload PCAP / start ingestion | ✖ | ✔ | ✔ |
| Export CSV/JSON, generate reports | ✖ | ✔ | ✔ |
| Register/validate datasets | ✖ | ✖ | ✔ |
| Activate/retire model versions | ✖ | ✖ | ✔ |
| Manage users, roles, settings | ✖ | ✖ | ✔ |
| Read audit logs, system events | ✖ | ✖ | ✔ |
| Control live capture / authorise interfaces | ✖ | ✖ | ✔ |

(Viewer export restriction is a deliberate assumption: exports can move bulk data out. Revisit on user input.)

## 3. Endpoints

### 3.1 `/auth`
| Method & path | Role | Notes |
|---|---|---|
| `POST /auth/login` | public (rate limited) | body `{username, password}` → `{access_token, expires_in, user}`; sets refresh cookie |
| `POST /auth/refresh` | cookie | rotates refresh token; reuse of a rotated token revokes the whole family |
| `POST /auth/logout` | any auth | revokes refresh token |
| `GET /auth/me` | any auth | current user + permissions |
| `POST /auth/change-password` | any auth | requires current password; policy-checked |

### 3.2 `/users` (added; C15)
| `GET /users`, `POST /users`, `GET/PATCH /users/{id}`, `POST /users/{id}/deactivate`, `POST /users/{id}/reset-password` | admin | cannot remove the last active admin; all actions audited |

### 3.3 `/dashboard` (all roles read)
| Endpoint | Returns |
|---|---|
| `GET /dashboard/summary?from&to` | total flows, benign vs flagged counts, active alerts, active model info |
| `GET /dashboard/traffic-timeseries?from&to&bucket` | flows per bucket (+ flagged) |
| `GET /dashboard/alerts-by-severity` | counts |
| `GET /dashboard/attack-categories` | counts |
| `GET /dashboard/detection-activity` | detections per bucket by method |
| `GET /dashboard/model-performance` | metrics **from stored experiments only**, labelled with dataset/experiment id |
| `GET /dashboard/recent-events` | latest alerts + system events |

Every response includes `data_origin: "ingested" | "demo"` so the UI can label demo data.

### 3.4 `/traffic`
| Endpoint | Role | Notes |
|---|---|---|
| `POST /traffic/ingestions` (multipart `file`) | analyst+ | validates extension, magic bytes (pcap/pcapng), size cap; `202` + job |
| `GET /traffic/ingestions`, `GET /traffic/ingestions/{id}` | all | status, counts, errors |
| `POST /traffic/ingestions/{id}/cancel` | analyst+ | cooperative cancel |
| `GET /traffic/flows` | all | filters: time, src/dst ip (CIDR allowed), ports, protocol, job, flagged |
| `GET /traffic/flows/{id}` | all | includes feature vector + linked alerts |
| `GET /traffic/interfaces` | all | |
| `PATCH /traffic/interfaces/{id}` | admin | authorise capture (requires note) |
| `POST /traffic/live/start`, `POST /traffic/live/stop`, `GET /traffic/live/status` | admin | **returns 404/403 unless `LIVE_CAPTURE_ENABLED=true`**; Phase P3 priority |

### 3.5 `/alerts`
| Endpoint | Role | Notes |
|---|---|---|
| `GET /alerts` | all | filters: severity[], status[], category[], method, model_version, from/to, `q` (IP/title), sort |
| `GET /alerts/{id}` | all | detail: flow, evidence, rule/model info, activity timeline |
| `POST /alerts/{id}/acknowledge` | analyst+ | sets `acknowledged_by/at` |
| `PATCH /alerts/{id}/status` | analyst+ | allowed transitions enforced server-side |
| `POST /alerts/{id}/comments` | analyst+ | |
| `GET /alerts/stats` | all | aggregates for filters |
| `GET /alerts/export?format=csv\|json&...filters` | analyst+ | streamed, audited, row cap |

### 3.6 `/models`
| `GET /models`, `GET /models/{id}`, `GET /models/{id}/versions` | all | |
| `GET /models/versions/{vid}` | all | metadata, hyperparameters, linked experiment, hash status |
| `POST /models/versions/{vid}/activate`, `/retire` | admin | verifies artifact SHA-256 before activation; audited |
| `GET /models/feature-schema` | all | documented features of the active schema version |

No model upload endpoint exists by design (R9).

### 3.7 `/datasets`
| `GET /datasets`, `GET /datasets/{id}` | all | |
| `POST /datasets` | admin | registers a **server-side path under the configured data dir** (path traversal guarded); never downloads |
| `POST /datasets/{id}/validate` | admin | background job: schema, missing values, dupes, class distribution |
| `GET /datasets/{id}/statistics` | all | stored validation output |

### 3.8 `/experiments`
| `GET /experiments`, `GET /experiments/{id}` | all | |
| `GET /experiments/{id}/curves` | all | ROC/PR points, confusion matrix, feature importance |
| `GET /experiments/compare?ids=a,b,c` | all | comparison table |
| `POST /experiments/import` | admin | imports a `result.json` produced by the CLI (schema-validated) |
| `POST /experiments/run` | admin | **optional / deferred**; background training job |

### 3.9 `/reports` (added; C15)
| `GET /reports/alerts`, `/reports/traffic`, `/reports/models/{version_id}`, `/reports/datasets/{id}` | analyst+ | JSON or CSV via `format`; HTML/PDF only if later promoted |

### 3.10 `/system`
| `GET /system/health` | public | liveness, no dependencies checked |
| `GET /system/ready` | public | DB reachable + migration at head; 503 otherwise |
| `GET /system/info` | all | version, schema version, active models, feature flags (no secrets) |
| `GET /system/events` | admin | system events |
| `GET /system/audit-logs` | admin | filterable |
| `GET/PATCH /system/settings` | admin | thresholds, retention, active model per task; validated, audited |

## 4. Example payloads

Alert (list item):
```json
{
  "id": "0b0f6b64-8b0c-4a53-9d63-7d2a1c1f6b11",
  "detected_at": "2026-12-13T08:31:02Z",
  "severity": "high",
  "status": "new",
  "attack_category": "PortScan",
  "detection_method": "rule",
  "rule_id": "scan.distinct_dst_ports",
  "model_version_id": null,
  "confidence": null,
  "title": "Port scan from 10.0.0.5",
  "src_ip": "10.0.0.5", "dst_ip": "10.0.0.20",
  "occurrence_count": 3
}
```
(Illustrative shape only; values are not real results.)

## 5. Contract rules

- Pydantic schemas are separate from ORM models; no ORM objects leave the service layer.
- Every mutating endpoint writes an audit log entry.
- Every list endpoint has a tested default limit and max limit.
- The frontend's TypeScript types are generated from the OpenAPI schema (task P5-T12) to prevent drift.
