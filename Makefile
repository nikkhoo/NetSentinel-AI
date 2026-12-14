# NetSentinel AI developer commands. `make help` lists them.
SHELL := /bin/bash
VENV ?= .venv
PY := $(VENV)/bin/python
PGURL := $(shell scripts/dev_postgres.sh url 2>/dev/null)

.DEFAULT_GOAL := help
.PHONY: help venv install lint fmt typecheck test test-backend test-frontend test-db-up test-db-down \
        migrate frontend-install frontend-build compose-config audit check clean

help: ## List commands
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  %-18s %s\n",$$1,$$2}'

venv: ## Create the Python virtualenv
	python3 -m venv $(VENV)

install: venv frontend-install ## Install Python (dev) and frontend dependencies
	$(PY) -m pip install -q -r backend/requirements/dev.txt -e ml -e traffic

frontend-install:
	cd frontend && npm ci

lint: ## Ruff (Python) + ESLint (frontend)
	$(VENV)/bin/ruff check . && $(VENV)/bin/ruff format --check .
	cd frontend && npm run -s lint

fmt: ## Auto-format Python
	$(VENV)/bin/ruff check . --fix && $(VENV)/bin/ruff format .

typecheck: ## mypy (Python) + tsc (frontend)
	$(VENV)/bin/mypy backend/app ml/netsentinel_ml traffic/netsentinel_traffic tests
	cd frontend && npm run -s typecheck

test: test-backend test-frontend ## All tests (DB tests need TEST_DATABASE_URL, otherwise they are SKIPPED)

test-backend:
	DATABASE_URL=$${DATABASE_URL:-postgresql+psycopg://x@127.0.0.1:1/x} $(PY) -m pytest -q

test-frontend:
	cd frontend && npm test -s

test-db-up: ## Start a throwaway local PostgreSQL (needs a local server install) for DB tests
	scripts/dev_postgres.sh start
	@echo 'export TEST_DATABASE_URL=$(PGURL)'

test-db-down: ## Stop the throwaway PostgreSQL
	scripts/dev_postgres.sh stop

migrate: ## Apply migrations to $$DATABASE_URL
	cd backend && ../$(VENV)/bin/alembic upgrade head

frontend-build:
	cd frontend && npm run build

compose-config: ## Validate Compose files (does not need a running Docker daemon)
	docker compose --env-file .env.example -f docker-compose.yml config -q
	docker compose --env-file .env.example -f docker-compose.yml -f docker-compose.dev.yml config -q
	docker compose --env-file .env.example -f docker-compose.yml -f docker-compose.prod.yml config -q

audit: ## Dependency vulnerability scans
	$(VENV)/bin/pip-audit -r backend/requirements/base.txt
	cd frontend && npm audit

check: lint typecheck test ## lint + typecheck + test

clean:
	rm -rf frontend/dist .pytest_cache .mypy_cache .ruff_cache
