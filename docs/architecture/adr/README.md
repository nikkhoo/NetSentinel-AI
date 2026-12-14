# Architecture Decision Records

The authoritative decision log is **[`/DECISIONS.md`](../../../DECISIONS.md)** (single file, append-only,
IDs `D-001`…). Each entry records context, decision, alternatives, reasoning, consequences and
disadvantages. Decisions are never rewritten; a change is a new decision that references the old one
and marks it `Superseded`.

If the log grows unwieldy, individual ADR files may be split out into this directory, with
`DECISIONS.md` keeping the index. That split would itself be logged as a decision.
