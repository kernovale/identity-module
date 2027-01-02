# Technical Spikes
**Status:** [SP-001](SP-001.md) to [SP-005](SP-005.md) pass. The maintainer has decided their proposals; the [M1 report](M1-REPORT.md#maintainer-decisions) lists the decisions and the tests they still need. [SP-008](SP-008.md) passes and is accepted. SP-006 and SP-007 are pending. The M3 extensions of SP-003, SP-004 and SP-005 and the new [SP-009](SP-009.md) wait for [Checkpoint B](../milestones/M3-CHECKPOINT-B.md).

Time-box each to a reproducible minimal experiment; record environment, steps/commands, observed results, limitations, decision, regression test conversion and reviewer. Do not commit spike prototypes as production code without review. P0 before major implementation; P1 before relevant slice.

| ID | Scope / verify | Acceptance | Timing |
|---|---|---|---|
| SP-001 | Node 24 patches, ESM, tsc, Nest decorators, generated Prisma client, pnpm lock/workspace, test/pack | clean build/test and isolated package install on Linux CI + local; exact versions | M1 |
| SP-002 | PostgreSQL 18 / Prisma 7 adapter, identity schema and separate migration history, shadow DB, default namespace, least privilege | clean/upgrade migration affects only intended schema; record ownership & drift strategy | M1 |
| SP-003 | Partial indexes, claim collision, same-family FK/index, row-lock order, read committed + transactional revalidation | real concurrent connections, no double claim/rotation, counters/reuse revoke commit despite rejection; SQL error mapping | M1 |
| SP-004 | Argon2id parameters and blocklist, bounded memory/queue admission | real hash verification, measured resource/latency and capacity; no unsafe parameter change; stress bounded | M1 |
| SP-005 | JWT ES256/typ/kid/claims/audience, secret cipher/HMAC separation, key rotation | vectors, invalid keys/alg/claims rejection, active/overlap/revoke and fail closed | M1 |
| SP-006 | Google authorization code/state/nonce/PKCE, issuer/subject, redirect allowlist and callback continuation | mock and controlled real browser smoke, no token leak, safe existing-account linking, authoritative email rules | before M5 |
| SP-007 | TOTP 6 digits/±1, pending replacement, recovery digest and atomic timestep consumption | known vectors, replay race and restricted recovery, no raw stored secrets | before M4 |
| SP-008 | PG outbox worker lease/fence and encrypted delivery payload, retry and expiry | real crash/duplicate/outage recovery, no network in transaction, cleanup and claims order | before M2 |
| SP-009 | Cookies and CSRF of the browser profiles in Chromium and WebKit | cookies are created, sent, rotated and cleared; scripts cannot read them; foreign origins are refused, whatever the CORS setup | M3.1 |

## Contract and clarification gates
Proposed physical columns / DTOs in this pack, exact endpoint status nuances, browser OIDC/reauth continuation and secure first-enrollment recovery-code delivery, profile-specific CSRF headers/cookie names, grant target canonicalization, pending-change expiry timestamp mapping (24h baseline), exact ASVS full applicability, password blocklist provenance, global rate/KDF limits, migration/version pins: must be confirmed by owner before relevant implementation freeze. No unverified decisions become automatic requirements merely from a diagram. For each finding document agreed policy vs proposed implementation. Never weaken a security rule to make a spike pass.
