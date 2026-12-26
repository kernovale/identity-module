# ADR 0004 — Primary authentication and restricted challenges

**Status:** Accepted design direction; implementation verification pending. **Source:** Design Review 002, 003, 006, 007B.

## Context
Multi-stage verification must not equal full login.

## Decision
Argon2id password, Google OIDC issuer+subject, existing account proof for link, TOTP local MFA/recovery, email OTP ownership only. Restricted expiring single-use contexts. Browser OIDC V1, native adapter candidate V1.1.

## Consequences / alternatives
No silent link by email, email fallback MFA, admin bypass, provider tokens persisted.

## Verification
SP-004/006/007, negative tests.

See [decision index](../DESIGN_DECISIONS.md).
