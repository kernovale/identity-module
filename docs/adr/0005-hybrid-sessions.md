# ADR 0005 — Hybrid sessions and strict refresh rotation

**Status:** Accepted design direction; implementation verification pending. **Source:** Design Review 004, 006, 007A.

## Context
Immediate server-side revocation needs authoritative state.

## Decision
RS256 short access JWT + PG primary account/session every protected request; 5/30/24 defaults; 256-bit opaque refresh + digest, strict rotation, reuse revokes family; no refresh idle extension.

## Consequences / alternatives
No JWT-only cache fallback, grace replay or other-family revoke; state check costs DB query; client single flight and no retry unknown rotation.

## Verification
SP-003/005; concurrency/outage/timeout/revocation tests.

See [decision index](../DESIGN_DECISIONS.md).
