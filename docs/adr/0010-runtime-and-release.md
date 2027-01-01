# ADR 0010 — Runtime baseline and engineering delivery

**Status:** Accepted design direction; implementation verification pending. **Source:** Design Review 008, 009.

## Context
Mature toolchain and evidence outweigh newest runtime.

## Decision
Node24 LTS V1.0 and V1.1, evaluate Node26 after V1.1; patch updates, ESM/pnpm, PostgreSQL18/Prisma7/Nest11 candidates; Nest12 replaces Nest11 if it passes the SP-001 checks before M2 (decided 2027-01-01). Vertical slices/spikes, fixed-version release, independent consumer, ASVS evidence and owner approval.

## Consequences / alternatives
No alternative runtime promise, no public distribution/license until agreed. Coverage/benchmarks are targets, not achievements.

## Verification
SP-001, M0–M8 gates, actual CI and approved release.

See [decision index](../DESIGN_DECISIONS.md).
