# Changelog

All notable changes are recorded here. Format: [Keep a Changelog](https://keepachangelog.com/). The project is
pre-release; nothing here is a stable API.

## [Unreleased]

### Added (Phase 3 - backend core, BC-T2 to BC-T6 and the F3/F5 security prerequisites)
- BC-T2 API plumbing (pagination, strict query parameters, JSON body limit, rate limiter, trusted-proxy client IP);
  BC-T3 Argon2id passwords, password policy and JWT/refresh-token primitives; BC-T4 migration `0002` and
  user/refresh-token repositories; BC-T5 independent audit and system-event services; BC-T6 authentication
  dependency and role-based permissions. None of these adds a login, refresh or logout endpoint.
- F3/F5 (PR #12): dummy password verification warmed up at startup; process-wide bounded Argon2 concurrency
  limiter with HTTP 503 + `Retry-After` mapping; `ARGON2_*` settings; backend container memory limit; stored-hash
  cost guard (encoded Argon2 parameters are validated before verification).

### Fixed (independent review, 2026-12-28)
- Unhandled 500 responses now carry `X-Request-ID`, the security headers and the real `request_id`, and are logged
  like other requests. A request id must now match the allowed pattern in full (a trailing newline was accepted).

### Added (Phase 3 - backend core, BC-T1)
- Dependencies for authentication and hardening: argon2-cffi, PyJWT, slowapi, email-validator (added in BC-T1; imported by later tasks). Python dependencies are still version ranges, not a lockfile.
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
- Docker images, Compose files (base/dev/prod), Makefile, CI workflow, pre-commit config.
- Tests: configuration, API basics, database/migrations (real PostgreSQL), import boundaries, repository hygiene, frontend.

### Design (Phase 1)
- Architecture, database, API and ML-methodology documents; tracking files.
