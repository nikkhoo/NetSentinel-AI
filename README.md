# NetSentinel AI

AI-powered Network Intrusion Detection and Threat Monitoring Platform - for **authorised, defensive** network
monitoring only.

> **Status: early development. Foundation (Phase 2) is done; the backend core (Phase 3 "BC") is in progress.**
> Implemented: backend skeleton (health/readiness), PostgreSQL migrations, security primitives (Argon2id password
> hashing with concurrency limits, JWT access tokens, RBAC and audit services), a frontend status page and
> Docker/CI scaffolding. **Not implemented yet:** any authentication endpoint (login/refresh/logout), PCAP
> ingestion, flow extraction, ML training/inference, detection, alerts and the dashboard. See [`PROJECT_STATUS.md`](PROJECT_STATUS.md) and [`ROADMAP.md`](ROADMAP.md).
> No experiment has been run and no datasets are included.

## Documents
| | |
|---|---|
| Current state / roadmap / decisions / experiments | [`PROJECT_STATUS.md`](PROJECT_STATUS.md), [`ROADMAP.md`](ROADMAP.md), [`DECISIONS.md`](DECISIONS.md), [`EXPERIMENT_LOG.md`](EXPERIMENT_LOG.md) |
| Design | [`docs/architecture/`](docs/architecture/00-technical-design.md) |
| ML experiment protocol | [`docs/academic/experiment_methodology.md`](docs/academic/experiment_methodology.md) |
| **Verify Docker/PostgreSQL on your machine** | [`docs/deployment/verification.md`](docs/deployment/verification.md) |
| Cookies and HTTPS (read before exposing login) | [`docs/deployment/cookies-and-https.md`](docs/deployment/cookies-and-https.md) |

## Quick start (local development, no Docker)
Requirements: Python 3.11+ (3.12 recommended), Node 22, a PostgreSQL 16 server.

```bash
make install                              # venv, Python deps, frontend deps
cp .env.example .env                      # then edit: SECRET_KEY, DB password / DATABASE_URL
make migrate                              # needs DATABASE_URL pointing at an existing, empty database
cd backend && PYTHONPATH=. ../.venv/bin/uvicorn app.main:create_app --factory --reload
cd frontend && npm run dev                # http://localhost:5173 (proxies /api to :8000)
```
The API docs are at `http://localhost:8000/api/v1/docs` outside production.

## Quick start (Docker Compose) - verified in CI, reported working by the maintainer
```bash
cp .env.example .env     # set POSTGRES_PASSWORD and SECRET_KEY (generate random values)
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build
# frontend: http://localhost:8080
```
The Compose files pass `docker compose config`, and the CI `compose-smoke` job builds and starts the stack on a
GitHub runner. A deployment on the maintainer's server is user-reported, not independently verified, and HTTPS is
not verified. Follow [`docs/deployment/verification.md`](docs/deployment/verification.md) to check your own host.

## Tests
```bash
make test-db-up && export TEST_DATABASE_URL=$(scripts/dev_postgres.sh url)   # optional local PostgreSQL
make check                                                                   # lint + typecheck + tests
```
Without `TEST_DATABASE_URL` the database tests are reported as **skipped**, not passed.

## Safety
Only monitor networks and traffic you are authorised to monitor. Live capture is disabled by default and not
implemented yet. The application never scans, exploits or intercepts traffic on its own.

## Licence
All rights reserved - decision pending ([`LICENSE`](LICENSE)).
