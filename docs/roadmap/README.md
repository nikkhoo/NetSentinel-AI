# Roadmap Documents

The canonical, always-current roadmap (phases, tasks, priorities, dependencies, acceptance
criteria, checkboxes) is **[`/ROADMAP.md`](../../ROADMAP.md)**. It is deliberately not duplicated here
to avoid drift. Related:

- Dependency graphs and critical path: [`../architecture/02-dependency-map.md`](../architecture/02-dependency-map.md)
- Current state: [`/PROJECT_STATUS.md`](../../PROJECT_STATUS.md)
- Decisions: [`/DECISIONS.md`](../../DECISIONS.md)
- Phase 3 (Backend Core) audit and task specification: [`phase3-backend-core-plan.md`](phase3-backend-core-plan.md) (BC-T1 implemented on the unmerged review branch `review/phase3-backend-core-plan`, PR #1; BC-T2…BC-T15 not started)

## Milestones

| Milestone | Phase | Demonstrable outcome |
|---|---|---|
| M0 | 1 | Approved design |
| M1 | 2 | `docker compose up` (verified on a Docker-capable host) shows backend + frontend + DB healthy; migrations apply |
| M2 | 3 | `make train` produces RF/XGB/IF artifacts + experiment records from a user-supplied dataset |
| M3 | 4 | `make demo-ingest` turns a PCAP into flows and rule alerts in the DB; ML optional |
| M4 | 5 | Login → upload PCAP → see alerts in dashboard |
| M5 | 6 | Security checks, integration tests, performance pass |
| M6 | 7 | Full docs, paper templates, demo scenarios |
| M7 (stretch) | post-MVP | live capture collector, Zeek adapter |
