# ADR 0006 — Session credential replacement and scoped grant

**Status:** Accepted design direction; implementation verification pending. **Source:** Design Review 003, 006, 007B. **Amended 2027-01-01:** TOTP confirmation.

## Context
Sensitive action needs fresh proof and ASVS 5.0.0 V7.2.4 session replacement.

## Decision
Reauth primary+required MFA, replace session sid/credentials, original deadlines preserved; 5m grant bound to replacement session, purpose, target and version; recheck and consume in mutation. TOTP setup takes one grant; the pending setup authorizes its own confirmation (REAUTH-002).

## Consequences / alternatives
No blanket recent-login, no extra permissions, old session revoked before delivery; subsequent security version mutation may revoke replacement also.

## Verification
Concurrent refresh/reauth, grant mismatch, stale authority and replay tests.

See [decision index](../DESIGN_DECISIONS.md).
