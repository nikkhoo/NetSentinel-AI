#!/usr/bin/env bash
# Throwaway local PostgreSQL for running the DB-backed tests WITHOUT Docker.
# Uses a locally installed PostgreSQL server (e.g. apt "postgresql-16"). Data lives in .local/ (gitignored).
#
#   scripts/dev_postgres.sh start    # init (first time) and start on 127.0.0.1:${PGPORT:-54329}
#   scripts/dev_postgres.sh url      # print the TEST_DATABASE_URL to export
#   scripts/dev_postgres.sh stop
#   scripts/dev_postgres.sh status
#
# This is for development/testing only: trust authentication on localhost, no password.
set -euo pipefail

PORT="${PGPORT:-54329}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PGDATA="${PGDATA:-$ROOT/.local/pgdata}"
PG_BIN="${PG_BIN:-$(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | sort -V | tail -1 || true)}"

if [[ -z "${PG_BIN}" || ! -x "${PG_BIN}/initdb" ]]; then
  echo "PostgreSQL server binaries not found. Install postgresql, or set PG_BIN." >&2
  echo "Alternative: use Docker (see docs/deployment/verification.md)." >&2
  exit 2
fi

# PostgreSQL refuses to run as root; switch to the 'postgres' OS user when needed.
run() {
  if [[ "$(id -u)" == "0" ]]; then runuser -u postgres -- "$@"; else "$@"; fi
}

case "${1:-}" in
  start)
    if [[ ! -d "$PGDATA" ]]; then
      mkdir -p "$PGDATA"
      [[ "$(id -u)" == "0" ]] && chown postgres:postgres "$PGDATA"
      run "$PG_BIN/initdb" -D "$PGDATA" -U postgres --auth=trust --encoding=UTF8 >/dev/null
    fi
    if run "$PG_BIN/pg_ctl" -D "$PGDATA" status >/dev/null 2>&1; then
      echo "already running on port $PORT"
    else
      run "$PG_BIN/pg_ctl" -D "$PGDATA" -o "-p $PORT -c listen_addresses=127.0.0.1 -c unix_socket_directories=/tmp" \
        -l "$PGDATA/server.log" -w start >/dev/null
      echo "started on 127.0.0.1:$PORT"
    fi
    ;;
  stop)
    run "$PG_BIN/pg_ctl" -D "$PGDATA" -m fast stop
    ;;
  status)
    run "$PG_BIN/pg_ctl" -D "$PGDATA" status
    ;;
  url)
    echo "postgresql+psycopg://postgres@127.0.0.1:$PORT/postgres"
    ;;
  *)
    echo "usage: $0 {start|stop|status|url}" >&2
    exit 1
    ;;
esac
