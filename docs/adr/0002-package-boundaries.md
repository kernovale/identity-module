# ADR 0002 — Four inward-dependent packages

**Status:** Accepted design direction; implementation verification pending. **Source:** Design Review 001, 007B, 008.

## Context
Three original packages risk coupling runtime security to NestJS or Core.

## Decision
Complete four packages core/prisma/node/nestjs. Host composition root, Core ports and application facade; explicit public exports and default-deny integration.

## Consequences / alternatives
More small packages or single all-in-one framework module rejected in V1; source dependency CI enforcement.

## Verification
See ARCHITECTURE and SP-001; no framework/Node import in Core.

See [decision index](../DESIGN_DECISIONS.md).
