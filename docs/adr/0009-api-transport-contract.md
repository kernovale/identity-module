# ADR 0009 — Stable application/HTTP contracts and server transport mode

**Status:** Accepted design direction; implementation verification pending. **Source:** Design Review 007B, 008. **Amended 2027-01-02:** M3 decision A7.

## Context
UI/runtime transports differ but use same rules.

## Decision
Domain services facade, REST+commands, RFC9457/error codes, OpenAPI3.1, server-owned BFF/cookie/native modes, cursor queries. One profile per mount. The Host implements the BFF session store; the module checks `Origin` itself. No cookie/ORM frameworks in Core.

## Consequences / alternatives
No client transport switch, token URLs or raw data. Exact DTO/header/callback details proposed; review before freeze.

## Verification
HTTP/packed contracts, CSRF tests, M0/M1 review.

See [decision index](../DESIGN_DECISIONS.md).
