# ADR 0008 — PostgreSQL UoW and durable outbox

**Status:** Accepted design direction; implementation verification pending. **Source:** Design Review 006, 007A, 008. **Amended 2027-01-01:** SP-008 and M2 decision A5. **Amended 2027-01-02:** M3 decisions A4 and A9.

## Context
State and audit must be consistent; email unreliable.

## Decision
25 logical tables (rate_limit_attempts, familiar_devices and rejection_counts added) plus one fixed row as authorization gate, schema-owned migrations, read committed + locks/constraints, explicit UoW; commit expected security failures, no external IO/KDF in tx. Encrypted PG outbox lease/retry, separate API/worker production. Replacing or using a proof cancels its message. Lease, retry and expiry use the PostgreSQL clock. Connections that touch the outbox set idle-in-transaction and lock timeouts and keepalives.

## Consequences / alternatives
No triggers, broker or exactly-once guarantee; host migration authority and operational burden.

## Verification
SP-002/003/008, actual migration/worker tests.

See [decision index](../DESIGN_DECISIONS.md).
