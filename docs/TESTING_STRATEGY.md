# Testing and Verification Strategy
The [M2 report](milestones/M2-REPORT.md) has the tests and results for registration and activation. Everything else is planned. Coverage is not measured yet.

```mermaid
flowchart TB
  REQ[Feature requirement] --> UNIT[Unit: pure domain / app fakes]
  REQ --> INT[Integration: real PostgreSQL and adapters]
  REQ --> CT[Contract: TypeScript exports and HTTP DTOs]
  REQ --> E2E[End-to-end: full workflows]
  UNIT --> EV[CI evidence]
  INT --> EV
  CT --> EV
  E2E --> EV
  SEC[Security tests span every layer] --> EV
```
Per PR: lint, typecheck, real build, dependency boundaries, unit, relevant integration, contract, security and E2E. No dummy scripts. Use Vitest candidate; actual runner compatible with ESM/Nest verified SP-001. Unit tests near packages, cross-package tests in tests/integration, security, contract, e2e. Fake clock/IDs/mail and local mock OIDC; production-like real PostgreSQL (no sqlite/in-memory stand-in for locks), real cryptography known vectors; dedicated real Google test account smoke before release. Never production credentials or personal data. Isolate database/test data, deterministic fixtures and concurrent connections.

## Required test groups
- Account lifecycle/email registry including pre-hijacking, pending expiry, concurrent signup/change, delete/reuse UUID.
- Password boundaries/blocklist/rehash, brute-force protection, lockout/replay, reset/suspension.
- OIDC validation/nonce/state/PKCE/redirect/subject, collision/proof, stale transaction.
- MFA challenge/recovery replay, exact TOTP window and counters, policy/admin, replacement. Reauth new session grants/target/concurrency.
- Access JWT validation and DB fail closed/revocation/version; idle vs absolute, meaningful activity; strict refresh reuse, two client races, lost reply; no cross-family damage.
- RBAC default deny/current union/protected role/delegation/self-mutation; resource ownership in product; query projection.
- Browser cookie CSRF/no-store/no exposure and native profile; HTTP status/trace errors, validation/unknown fields; package public API and OpenAPI compatibility.
- Migrate clean/upgrades and native constraints; worker concurrent leases/crash/retry/expiry, retention/cleanup and no resurrection; outbox encrypted/log redaction, dependency outage.
 
## Coverage
Core line >=85%, branch >=80% initial target, enforce progressively with actual suites; 100% of identified mandatory critical requirements linked to evidence, all V1 acceptance pass. Metrics are not proof of absence of flaws. No fabricated coverage. Requirements in test names/suites or trace PR evidence.

## Performance/reliability baseline
SP-004 measures Argon2id reference resource budget and caps; M7 benchmark login, auth verification DB latency, refresh rotation contention, authorization, outbox throughput and revocation. Record CPU/memory, runtime patch, DB/pool, KDF, request mix, concurrency 10/25/50/100 or adapted safe load, p50/p95/p99, errors/resource use. Verify bounded work and normal request availability. No promised throughput or latency SLA before measured baseline. Fault inject DB/key/SMTP outage and worker crash; fail closed on indispensable authority, email retries durable.
 
## Test evidence
Exact command/environment, requirement/test suite, observed pass/fail, CI link, unexecuted checks/reason, owner review. Remaining gaps and residual risks explicitly recorded; no Critical/High or required control failure at release.
