# M2 Report: Registration and Activation
**Status: PASS. Merge readiness: READY**, as long as CI passes on the last commit of [PR 5](https://github.com/kernovale/identity-module/pull/5). See [section 12](#12-merge-readiness). The merge is the maintainer's decision.

The first version of this report was BLOCKED by two decisions and by CI. The maintainer decided both on 2027-01-02, see [A9](M2-CHECKPOINT-A.md#a9-decisions-after-the-first-m2-report).

Tests passing here is no claim of ASVS conformance or readiness for production.

## 1. Requirements
Specifications are in [`specs/`](../../specs/README.md), acceptance criteria in the [plan](M2-PLAN.md#requirements).

| Requirement | Implementation | Tests |
|---|---|---|
| ACC-001, ACC-002 addresses, pending accounts, reclaiming | `identity-core/src/domain`, `application/registration.ts`, `identity-prisma/src/stores.ts` | Core `domain`, `registration`; Prisma `registration`, `races`, `cleanup` |
| AUTH-001 registration, pre-hijacking, no login | `application/registration.ts` | Core `registration`; `tests/database/http`, `leaks` |
| EMAIL-001 link proof, resend | `application/registration.ts`, `identity-node` proofs | Core `registration` (59 and 60 seconds); `tests/database/registration` |
| EMAIL-002 codes | The same, `identity-prisma` limits | Core `registration`; Prisma `limits`; `tests/database/http` |
| PWD-001 password policy | `identity-core/src/domain/credential`, `identity-node` hashing and block list | Core `domain`; Node `hashing`, `security` |
| AUTHZ-002 default role | `deployRoles`, activation | Prisma `roles`, `races` |
| SEC-001 limits | `identity-prisma` limits, `identity-node` hash queue | Prisma `limits`; Node `hashing`; `tests/database/http` |
| SEC-002, SEC-003 keys, proofs | `identity-node` keys, sealer, proofs | Node `keys`, `security` |
| SEC-004, API-002, API-003 HTTP | `identity-nestjs` | Nest `http`, `proxies`; `tests/contract/openapi` |
| SEC-005 events, no leaks | All packages | `tests/database/leaks` |
| SEC-006 failure refuses | `identity-prisma/src/errors.ts`, Core | Prisma `outages`; `tests/database/http` |
| INF-001 to INF-004 packages, startup, database rights | Lint rules, startup checks, migration | `tests/contract/boundaries`, `tests/packed/host`; Core `configuration`; Prisma `rights`, `migration` |

## 2. Acceptance and gates
| M1 gate | Result | Evidence | Limits |
|---|---|---|---|
| SP-008 | Closed | Accepted by the maintainer on 2027-01-01 | At least once: a mail can arrive twice |
| Default role | Closed | Prisma `roles`, `races`. Decisions A1, A2 | M6 must refuse unsafe changes at runtime |
| M2 tables | Closed | A5, migration review in 2.3, recorded catalog in Prisma `migration` | Changes need a new migration |
| Key provider | Closed | Node `keys`, `security`; Prisma and HTTP failure tests | No real secret manager tested |
| Data classification | Closed | A8, `tests/database/leaks` | |
| Read committed | Closed | Prisma `limits`, `races` with a repeatable read default; lint rule | |
| Password length | Closed | Core `domain`, `tests/contract/openapi` | |
| Node.js 24.7.0 | Closed | `engines` in all packages | Tests ran on 24.24.0 only |
| Block list | Closed | Node `security`: source, version, hash, licence; the Host can replace it | Source from 2020. V6.2.12 stays a gap |
| Prisma engine | Closed | `tests/packed/host`: wrong file refused, pinned one works. [Guide](../INTEGRATION.md#installation-m2) names the overrides | |
| Proof in the fragment | Closed | `tests/database/registration` reads the received mail | |
| Maintenance role | Closed | Prisma `rights`, `cleanup` | |
| Resend interval, code limit | Closed | Core `registration`, Prisma `limits` | |
| Remediation period | Closed | A4, `audit.yml` | The daily scan starts on `main` |
| Host configuration | Closed | Core `configuration`, Node `smtp`, `tests/database/example`. Decisions A3 and A9 | |

[Roadmap](../ROADMAP.md) acceptance: register, verify and activate work end to end; no login; concurrency and email retry are tested. Safe enumeration: same answers, and no difference in time in the [measurement](#timing), which has limits.

## 3. SP-008 and decisions
[SP-008](../technical-spikes/SP-008.md) passed and is accepted. The accepted decisions A1 to A9 are in [checkpoint A](M2-CHECKPOINT-A.md). Choices made later are in the plan, for [M2.4](M2-PLAN.md#choices-made-in-m24) and [M2.5](M2-PLAN.md#choices-made-in-m25).

## 4. Architecture and public contracts
- Four packages with the boundaries of ADR 0002. Core imports neither NestJS nor Prisma.
- New runtime dependency: `nodemailer` 11.4.1 (approved, B2). New test dependencies: `ajv`, `yaml`.
- `identity-core` is a peer dependency of the adapters. All four packages must be released together.
- HTTP: three `POST` routes, as in the [OpenAPI file](../api/openapi.v1.yaml). Problem answers can also hold `errors` with `field` and `reason`.
- Nothing has been published, so no consumer has to change anything.

## 5. Database
One [migration](../../packages/identity-prisma/prisma/migrations/20270101000000_registration/migration.sql) creates 12 tables and the gate, without triggers or routines. Tested: an empty database, a repeated and a simultaneous run, a changed file, a failed run, wrong rights, and that product tables stay untouched. There is no earlier version to upgrade from.

## 6. Tests
On macOS (Apple M4), Node.js 24.24.0, PostgreSQL 18.7, for commit `de37b47`, the last one that changes code:

| Command | Result |
|---|---|
| `pnpm typecheck`, `pnpm lint` | Pass |
| `pnpm test` | 641 passed |
| `pnpm test:database` | 322 passed |
| `pnpm test:packed` | 2 passed |
| `verify-clean.sh` (clean checkout, SP-001) | 48 passed |
| `pnpm audit` | No known vulnerabilities |

**Found in 2.6:** when two people registered the same address at the same moment, PostgreSQL wrote that address into its own log. The insert now avoids the error, and a test covers it. The README tells Hosts which log settings would also show addresses.

### Timing
"Separation" is the chance that an answer for this address takes longer than one for an unknown address. 0.50 means no difference; near 0 or 1, a single answer is enough to tell them apart. One request at a time, on the same machine.

**Before the minimum answer time**, 200 answers per value:

| Request | Pending | Active | Suspended |
|---|---|---|---|
| Register | 0.40 | 0.11 | 0.12 |
| Resend | 0.99 | 0.82 | 0.79 |
| Wrong code | 0.98 | 0.88 | 0.87 |

**With it**, 100 answers per value and the shortest time that is allowed, 100 ms:

| Request | Pending | Active | Suspended |
|---|---|---|---|
| Register | 0.46 | 0.46 | 0.48 |
| Register again within a minute | 0.47 | 0.52 | 0.50 |
| Resend | 0.56 | 0.53 | 0.52 |
| Wrong code | 0.52 | 0.51 | 0.53 |

- **Meaning:** with 100 answers, values from about 0.42 to 0.58 are normal chance. So no difference is visible here. A much longer measurement could still find a smaller one.
- **Limit:** work that takes longer than the minimum is not hidden. **One client can cause that** for registrations: it fills the queue for password hashes (8 waiting) and then registers the address it wants to test.
  - The reviewer showed it with the minimum of 100 ms: separation 0.18 behind a full queue.
  - With the default of 500 ms it is hidden on a fast server like the Apple M4, by calculation. On a server with about 125 ms per hash, answers take longer than 500 ms. A simulation gave 0.40 with 50 answers, which is no clear result.
  - Each attempt costs the client its limit of 10 registrations in 15 minutes.
  - The [README](../../packages/identity-nestjs/README.md) tells Hosts how to choose the value.
- **Corrected:** the first table for "register again" came from unequal preparation in the measurement, so it is left out above.
- **Not measured:** a network, load, another machine.

## 7. CI and tested revision
The [first run](https://github.com/kernovale/identity-module/actions/runs/53174111280) was on `e148933`: `quality`, `compatibility` and `spikes` passed, `database` failed. The tests used more than the 100 connections that PostgreSQL allows by default; the local database allowed 400. The tests now close their pools and used at most 65 in samples every 0.3 seconds. That fix changed no product code.

| Commit | Run | Result |
|---|---|---|
| `b61c132` | [53178376151](https://github.com/kernovale/identity-module/actions/runs/53178376151) | All four jobs passed |
| `de37b47`, last code | [53239863104](https://github.com/kernovale/identity-module/actions/runs/53239863104) | All four jobs passed |

After `de37b47` only documents changed. The run for the last commit is in [PR 5](https://github.com/kernovale/identity-module/pull/5).

The `database` job now also runs the packed Host; no existing check was removed. Local results are for the commit named in [section 6](#6-tests). The timing was measured at `8975ccd` (before) and `0eebe1e` (with the minimum time).

## 8. Independent reviews
Separate Claude sub-agents, review-only. Details are in the [plan](M2-PLAN.md) and the [SP-008 report](../technical-spikes/SP-008.md#independent-review).

| Part | Reviewed commit | Findings | State |
|---|---|---|---|
| SP-008 | `01cf9a3` and later | No P0 or P1, 7 P2 | Corrected |
| Core | `6cfbe17` | No P0 or P1, 5 P2 | Corrected. Rate limit events belong to M3 |
| Persistence | `449584a` | **2 P1**, 2 P2, 10 P3 | Corrected except one P3 without effect |
| Cryptography, worker, mail | `85b39a0` | No P0 or P1, 1 P2, 9 P3 | Corrected except two tests of low impact |
| HTTP, example | `cb0d821` | No P0 or P1, 2 P2, 15 P3 | Corrected except a few tests of low impact |
| All of M2, by a new reviewer | `43b67a5`, `feaffcd`, `0eebe1e` | No P0 or P1, 1 P2, 10 P3 | Corrected, see below |

The final review found that API and worker accepted an unencrypted connection to a remote database without a warning. Now `sslmode` is required there, by the same rule as for `identity-migrate`. The three P3 were a missing test for start errors, no mention of `defaultRole` for Hosts, and a rare chance failure of the leak search.

The same reviewer checked these fixes and closed all four. Three more P3 came up: `NODE_TLS_REJECT_UNAUTHORIZED=0` switched off the certificate check for PostgreSQL, a malformed URL could avoid the new rule, and this report named an old commit. They are corrected in `27bff4f` and in this file. A third round checked them together with the minimum answer time, at `0eebe1e`: no P0 to P2 and four P3, about the hash queue (see [Timing](#timing)), outdated lines in this report and in the plan, and an unclear error for some local TLS settings. They are corrected in `7f93d2c` and `b61c132`.

### Final review of the last corrections
A new reviewer without any part in M2 checked `0eebe1e` to `b61c132`, and then the fixes. **Last independently reviewed commit: `de37b4732175f36a087f425e3733072a716fdf4f`.** It contains all code of M2. No P0 or P1.

| Finding | Severity | State |
|---|---|---|
| A local database URL with `sslrootcert` and no `sslmode` used clear text. `7f93d2c` caused it | P2 | Fixed: refused. Closed by the reviewer |
| The rule for the minimum answer time was too low for two parallel hashes | P2 | Corrected, closed |
| The missing code key in `OTP` mode can also reveal active accounts, and Hosts were not told | P2 | Documented and assigned, closed. The risk itself stays, see [section 9](#9-remaining-risks) |
| `sslmode` got lost after `?` or a fragment; unclear error, no clear text | P3 | Fixed, closed |
| `PGSSLNEGOTIATION=direct` broke a local database | P3 | Fixed, closed |
| Risks had no milestone or gate | P3 | Assigned, closed |
| Two outdated rows in the threat model | P3 | Corrected, closed |
| The `fingerprint` does not show a different key state, and the advice after a leak had no starting point | P3 | Corrected in the README after the review, documentation only |

The reviewer compared 415,800 generated database URLs: every accepted one means the same to the driver as before. 10 of 10 deliberate faults were noticed.

Implementer and reviewers share a model family, so they can share blind spots.

## 9. Remaining risks
The severities and assignments are the implementer's proposal. Release gate R3 requires that the maintainer reviews every low and medium risk; nothing here is accepted beyond what the table names.

| Risk | Severity | Handling now | Assigned to |
|---|---|---|---|
| **Answer times reveal accounts when the work takes longer than the minimum time.** One client can cause that for registrations, with nine requests, see [Timing](#timing) | Medium on slow servers | `limits.minimumAnswerMs`, rule for its value in the [README](../../packages/identity-nestjs/README.md) | M3: login shares the hash queue, decide together. M7: load test. Gates R3, R5 |
| **In `OTP` mode, a missing code key reveals accounts:** 503 instead of 400. Pending addresses until the codes expire; active ones too while instances have different keys. Such requests use up no attempts, only the limit per IP. The owner cannot confirm meanwhile | Medium, `OTP` mode only | `LINK` is the default. Start refuses `OTP` without a key. Rotation order and warning in the [README](../../packages/identity-node/README.md), `KEY_UNAVAILABLE` events. `fingerprint` shows missing and different keys, not different states | M7: key operations and incident runbook. Gates R3, R5: decide before `OTP` is used in production |
| Email codes can be guessed or blocked by a stranger | Medium, `OTP` mode only | Limits; accepted with A6 | Gate R3 |
| A mail can arrive twice, or up to 10 times when a provider always answers too late | Low | Accepted with SP-008. Only the newest proof works | M7: outbox under load. Gate R5 |
| A stranger can trigger up to five mails an hour to an address | Low | Accepted limit (A7) | Gate R3 |
| Middleware and interceptors of the Host can log bodies | Low | README | M8: separate Consumer. Gate R3 |
| Slow uploads are limited only by Node.js and the proxy | Low | README | M7. Gate R5 |
| Not tested: real mail provider, reverse proxy, browser, connection pooler, failover, load | Unknown until tested | Stated | M7: load, failover, pooler, proxy. M8: mail provider, browser. Gate R5 |
| Breached passwords since 2020 are not in the block list | Medium | The Host can replace the list | Gate R3 (ASVS V6.2.12) |

## 10. Before M3
1. ES256 passes the SP-005 tests again.
2. Design for familiar devices is accepted.
3. Login uses the same minimum answer time (A9).
4. The other M3 gates of the [M1 report](../technical-spikes/M1-REPORT.md#work-that-follows-from-the-decisions): sliding failure window, rate limit events, cookies with `__Host-`.

## 11. Retrospective
- **Worked:** the worker spike before the product code. Its hardest case, a worker with a wrong key, shaped the final design.
- **Worked:** putting deliberate faults into the code. It showed tests that passed for the wrong reason.
- **Worked:** reviews per part. The two P1 in persistence were found before other code depended on it.
- **Did not work:** CI ran only at the end, because nothing was pushed. It then found at once that the tests depended on a local database setting.
- **Did not work:** timing was measured last, although it can change the design.
- **Next:** push early in M3, and measure login timing together with its first implementation.

## 12. Merge readiness
**READY**, as long as CI passes on the last commit.

| Condition | State |
|---|---|
| 15 gates | Closed. Since `0eebe1e` only `identity-prisma` changed in code, and its tests pass |
| SP-008 | Acceptance still valid: the worker has not changed since its review at `85b39a0`, and its tests pass |
| Exit criteria of the [roadmap](../ROADMAP.md) | Met, see [section 2](#2-acceptance-and-gates) |
| Blocking review findings | None open |
| Merge into `main` | No conflicts |
| Known risks | [Section 9](#9-remaining-risks). Two Medium ones about account enumeration stay open and need the maintainer's review at gate R3 |

READY is about merging M2 into `main`. It is no release and no approval for production.
