# Changelog

All notable changes are recorded here. Format: [Keep a Changelog](https://keepachangelog.com/). The project is
pre-release; nothing here is a stable API.

## [Unreleased]

### Added (Phase 3 - backend core, BC-T1)
- Dependencies for authentication and hardening: argon2-cffi, PyJWT, slowapi, email-validator (not yet imported).
- Optional authentication/limit settings with safe defaults; `COOKIE_SECURE` defaults to false (HTTP deployment).
- `docs/deployment/cookies-and-https.md`.
- Review fixes: `AUTH_RATE_LIMIT` uses full-string validation; `TRUSTED_PROXY_CIDRS` rejects host bits and overly broad
  networks (IPv4 broader than /8, IPv6 broader than /16); `PASSWORD_MIN_LENGTH` and `MAX_JSON_BODY_BYTES` reach the
  backend container through Compose.

### Added (Phase 2 - foundation)
- Backend skeleton: environment-based configuration that fails fast, structured JSON logging with request IDs,
  RFC 7807 error responses, security headers, `GET /api/v1/system/health` and `/system/ready`.
- PostgreSQL layer: SQLAlchemy 2.0 models and the first Alembic migration (roles, users, refresh_tokens,
  audit_logs, system_events, app_settings); roles seeded, no default users.
- Library skeletons `netsentinel_ml` and `netsentinel_traffic` (no functionality yet).
- Frontend skeleton (React, TypeScript, Vite, Tailwind) with a live system-status page.
- Docker images, Compose files (base/dev/prod), Makefile, CI workflow (not yet run), pre-commit config.
- Tests: configuration, API basics, database/migrations (real PostgreSQL), import boundaries, repository hygiene, frontend.

### Design (Phase 1)
- Architecture, database, API and ML-methodology documents; tracking files.
