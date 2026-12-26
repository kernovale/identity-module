# ADR 0003 — Account and unified email claims

**Status:** Accepted design direction; implementation verification pending. **Source:** Design Review 002, 003, 007A.

## Context
Email mutable; cross-record collisions and pre-hijack must be prevented.

## Decision
Stable UUID; one canonical current and one reserved email in claim registry, original + normalized; soft deletion; 24h cooling after new email proof; no backup email. Verify pending credential safely, no auto-login.

## Consequences / alternatives
No separate unique email fields or restoring deleted account; account product data unaffected.

## Verification
SP-003 unique/atomic claims; email and account acceptance.

See [decision index](../DESIGN_DECISIONS.md).
