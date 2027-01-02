# ADR 0005 — Hybrid sessions and strict refresh rotation

**Status:** Accepted design direction; implementation verification pending. **Source:** Design Review 004, 006, 007A. **Amended 2027-01-01:** ES256 replaces RS256. **Amended 2027-01-02:** M3 decisions A4 to A6.

## Context
Immediate server-side revocation needs authoritative state.

## Decision
ES256 short access JWT + PG primary account/session every protected request; 5/30/24 defaults; 256-bit opaque refresh + digest, strict rotation, reuse revokes family; no refresh idle extension. The session row alone decides whether its family is alive. Reuse is judged before any refresh limit. Signing is the last step inside the transaction, with a local key.

## Consequences / alternatives
No JWT-only cache fallback, grace replay or other-family revoke; state check costs DB query; client single flight and no retry unknown rotation. ES256 (P-256) gives the 128-bit strength of ASVS V11.2.3 with shorter tokens than RSA 3072 and faster signing. Verification runs on every request and is slower, 0.050 ms against 0.032 ms for RSA 3072 on an Apple M4 ([SP-005](../technical-spikes/SP-005.md)). That is small next to the database check of the same request.

## Verification
SP-003/005; SP-005 was repeated with ES256 on 2027-01-02; concurrency/outage/timeout/revocation tests.

See [decision index](../DESIGN_DECISIONS.md).
