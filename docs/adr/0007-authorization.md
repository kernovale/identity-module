# ADR 0007 — Flat product RBAC and delegation

**Status:** Accepted design direction; implementation verification pending. **Source:** Design Review 005, 007B.

## Context
Permission usage is distinct from authority to grant.

## Decision
Current role-union, deploy-owned permission catalog and protected roles, optional default role, explicit admin local MFA/reauth; trusted bootstrap, separate delegation allowlists and resource ownership.

## Consequences / alternatives
No direct grants, wildcard, inheritance, implicit super-admin or runtime protected mutations. Organization extension optional V1.1.

## Verification
RBAC/admin and independent ownership tests.

See [decision index](../DESIGN_DECISIONS.md).
