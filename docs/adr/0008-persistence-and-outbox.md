# ADR 0008 — PostgreSQL UoW and durable outbox

**Status:** Accepted design direction; implementation verification pending. **Source:** Design Review 006, 007A, 008.

## Context
State and audit must be consistent; email unreliable.

## Decision
22 logical tables plus one fixed row as authorization gate (added 2027-01-01, untested), schema-owned migrations, read committed + locks/constraints, explicit UoW; commit expected security failures, no external IO/KDF in tx. Encrypted PG outbox lease/retry, separate API/worker production.

## Consequences / alternatives
No triggers, broker or exactly-once guarantee; host migration authority and operational burden.

## Verification
SP-002/003/008, actual migration/worker tests.

See [decision index](../DESIGN_DECISIONS.md).
