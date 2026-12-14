# Contributing

The licence is undecided (see `LICENSE`, D-018), so external contributions cannot be accepted yet.
These rules apply to the project team.

## Principles
- Read `DECISIONS.md` first. Significant decisions are logged there as new entries; old ones are never rewritten.
- Never fabricate results. Nothing may be reported as passing, verified or complete unless it was run/checked.
- Benchmark and Deployable feature tracks stay strictly separate (D-003).
- No datasets, PCAPs, model binaries or secrets in Git (`.gitignore` + `tests/test_repo_hygiene.py` enforce this).
- Dependency rules (D-001) are enforced by `tests/test_import_boundaries.py`.

## Workflow
```bash
make install          # venv + Python + frontend dependencies
make check            # lint + typecheck + tests
make test-db-up       # optional: throwaway local PostgreSQL so DB tests run (otherwise they are skipped)
export TEST_DATABASE_URL=...   # printed by make test-db-up
```
- Python: ruff + mypy (strict) + pytest. Frontend: ESLint + tsc + Vitest.
- Skipped tests are not passes: report them as skipped.
- Update `PROJECT_STATUS.md` and `ROADMAP.md` when a task is verified complete; `EXPERIMENT_LOG.md` only from real runs.
