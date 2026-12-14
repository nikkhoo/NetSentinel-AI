# Verification guide: Docker and PostgreSQL (run on your machine)

Purpose: the authors' sandbox has no reachable Docker daemon, so everything below that involves **building or
running containers is UNVERIFIED** until you run it (DECISIONS D-019). Please report each result
(PASS / FAIL + output) so `PROJECT_STATUS.md` and ROADMAP task **P2-T7b** can be updated.

Prerequisites: Docker Engine 24+ with the Compose plugin v2, `curl`, ~2 GB free disk, ports 8080 (and 5432/8000 in dev mode) free.

## 0. What was already verified without Docker (for context)
| Check | Verified by authors | Evidence |
|---|---|---|
| `docker compose config` for base, dev and prod files | Yes (static) | `make compose-config` |
| Compose refuses to start without `POSTGRES_PASSWORD`/`SECRET_KEY` | Yes (static) | interpolation error |
| `alembic upgrade head` / `downgrade base` on PostgreSQL 16 | Yes (local server) | `backend/tests/test_database.py` |
| Backend started with the image's `uvicorn ... --factory` command | Yes (host process, not container) | manual smoke test |
| Docker image builds, container health checks, volumes, non-root user, nginx proxy | **No** | steps below |

## 1. Prepare configuration
```bash
cp .env.example .env
python3 - <<'PY'
import re, secrets, pathlib
p = pathlib.Path(".env"); t = p.read_text()
t = t.replace("REPLACE_WITH_GENERATED_SECRET_AT_LEAST_32_CHARS", secrets.token_urlsafe(48))
pw = secrets.token_urlsafe(24)
t = t.replace("REPLACE_WITH_GENERATED_DB_PASSWORD", pw)
p.write_text(t)
PY
grep -c REPLACE .env   # expect 0
```
`.env` is gitignored. Never commit it.

## 2. Static checks
```bash
docker compose config -q && echo PASS
make compose-config
```

## 3. Build and start
```bash
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build -d
docker compose ps                  # expect: db healthy, migrate exited (0), backend healthy, frontend healthy
docker compose logs migrate | tail # expect: "Running upgrade  -> 0001"
```
| # | Check | Command | Expected |
|---|---|---|---|
| 3.1 | Images build | (the `up --build` above) | no errors |
| 3.2 | Migration ran once and exited 0 | `docker compose ps -a migrate` | `Exited (0)` |
| 3.3 | Backend liveness | `curl -s localhost:8000/api/v1/system/health` | `{"status":"ok","version":"0.1.0"}` |
| 3.4 | Backend readiness | `curl -s -w '%{http_code}' localhost:8000/api/v1/system/ready` | `200`, `database: ok`, `migrations: ok` |
| 3.5 | Frontend serves SPA | `curl -sI localhost:8080/` | `200`, `x-frame-options: DENY` |
| 3.6 | Frontend proxies API | `curl -s localhost:8080/api/v1/system/health` | same JSON as 3.3 |
| 3.7 | Frontend health | `curl -s localhost:8080/healthz` | `ok` |
| 3.8 | Backend runs as non-root | `docker compose exec backend id -u` | `10001` |
| 3.9 | DB not published in base config | `docker compose -f docker-compose.yml up -d` then `docker compose port db 5432` | no mapping |
| 3.10 | Structured logs | `docker compose logs backend \| tail -3` | one JSON object per line (prod) |

## 4. Persistence and restart
```bash
docker compose exec db psql -U netsentinel -d netsentinel -c "\dt"      # 7 tables incl. alembic_version
docker compose exec db psql -U netsentinel -d netsentinel -c "select name from roles"   # admin, analyst, viewer
docker compose exec db psql -U netsentinel -d netsentinel -c "select count(*) from users"  # 0 (no default users)
docker compose down && docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d
docker compose exec db psql -U netsentinel -d netsentinel -c "\dt"      # data volume survived
```

## 5. Failure behaviour
```bash
docker compose stop db
curl -s -w '%{http_code}\n' localhost:8000/api/v1/system/ready   # expect 503, body shows database: unreachable, no hostnames/passwords
curl -s -w '%{http_code}\n' localhost:8000/api/v1/system/health  # expect still 200 (liveness has no dependencies)
docker compose start db
```

## 6. Production-profile smoke test
```bash
docker compose down
docker compose -f docker-compose.yml -f docker-compose.prod.yml up --build -d
curl -s -o /dev/null -w '%{http_code}\n' localhost:8080/api/v1/docs    # expect 404 (docs disabled in production)
docker compose exec backend sh -c 'touch /srv/x' ; echo $?             # expect non-zero (read-only root filesystem)
```

## 7. Backup and restore drill (PostgreSQL)
```bash
docker compose exec -T db pg_dump -U netsentinel -d netsentinel -Fc > backup.dump
docker compose exec -T db psql -U netsentinel -d postgres -c "DROP DATABASE netsentinel WITH (FORCE)" -c "CREATE DATABASE netsentinel"
docker compose exec -T db pg_restore -U netsentinel -d netsentinel < backup.dump
docker compose exec db psql -U netsentinel -d netsentinel -c "select count(*) from roles"   # 3
```
(`backup.dump` is gitignored by pattern only if you add it; keep backups out of Git.)

## 8. Run the full test suite against your PostgreSQL
```bash
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d db
export TEST_DATABASE_URL="postgresql+psycopg://netsentinel:<your POSTGRES_PASSWORD>@localhost:5432/postgres"
make install && make check
# expect: DB tests RUN (not skipped). Check the summary line for "skipped".
```

## 9. Clean up
```bash
docker compose down -v      # -v deletes the database volume
```

## Report template
```
Host OS / Docker version:
3.1..3.10: PASS/FAIL (+ output for failures)
4: PASS/FAIL
5: PASS/FAIL
6: PASS/FAIL
7: PASS/FAIL
8: tests passed / failed / skipped:
```
