# ADR 0001 — Embedded identity library

**Status:** Accepted design direction; implementation verification pending. **Source:** Design Review 001.

## Context
Kernovale products need shared capability, not shared account authority.

## Decision
Each product composes its own identity runtime/database, issuer/audience/keys; stable UUID ID; Host owns business profile/ownership. No centralized SSO.

## Consequences / alternatives
Central server rejected for V1; shared package does not imply account portability.

## Verification
Independent consumer verifies scope and token isolation, later organization extension separately.

See [decision index](../DESIGN_DECISIONS.md).
