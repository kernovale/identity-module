# M2 Report: Registration and Activation
**Status: BLOCKED.** Implementation, tests and documents are finished. Three things are missing, and only the maintainer can provide them:

| # | Missing | Proposal |
|---|---|---|
| 1 | **CI on the final commit.** See the checks of [PR 5](https://github.com/kernovale/identity-module/pull/5) | All four jobs must pass there |
| 2 | **Decision on [timing](#timing).** Answer times show whether an address is registered. The [specification](../../specs/authentication/authentication.md) wants no timing signal | Answer no earlier than a fixed time, or accept the difference as a known limit |
| 3 | **Decision on a changed rule.** The API starts without mail settings. [A3](M2-CHECKPOINT-A.md#a3-host-configuration) says that it must refuse | Keep it: only the worker sends mail, so the API needs no SMTP password |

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
| Prisma engine | Closed | `tests/packed/host`: wrong file refused, pinned one works. [Guide](../INTEGRATION.md#installation-m2) names the overrides | TLS of the engine tested on macOS only |
| Proof in the fragment | Closed | `tests/database/registration` reads the received mail | |
| Maintenance role | Closed | Prisma `rights`, `cleanup` | |
| Resend interval, code limit | Closed | Core `registration`, Prisma `limits` | |
| Remediation period | Closed | A4, `audit.yml` | The daily scan starts on `main` |
| Host configuration | **Open** | Core `configuration`, Node `smtp`, `tests/database/example` | Missing item 3 above |

[Roadmap](../ROADMAP.md) acceptance: register, verify and activate work end to end; no login; concurrency and email retry are tested. "Safe enumeration" depends on missing item 2.

## 3. SP-008 and decisions
[SP-008](../technical-spikes/SP-008.md) passed and is accepted. The accepted decisions A1 to A8 are in [checkpoint A](M2-CHECKPOINT-A.md). Choices made later are in the plan, for [M2.4](M2-PLAN.md#choices-made-in-m24) and [M2.5](M2-PLAN.md#choices-made-in-m25).

## 4. Architecture and public contracts
- Four packages with the boundaries of ADR 0002. Core imports neither NestJS nor Prisma.
- New runtime dependency: `nodemailer` 11.4.1 (approved, B2). New test dependencies: `ajv`, `yaml`.
- `identity-core` is a peer dependency of the adapters. All four packages must be released together.
- HTTP: three `POST` routes, as in the [OpenAPI file](../api/openapi.v1.yaml). Problem answers can also hold `errors` with `field` and `reason`.
- Nothing has been published, so no consumer has to change anything.

## 5. Database
One [migration](../../packages/identity-prisma/prisma/migrations/20270101000000_registration/migration.sql) creates 12 tables and the gate, without triggers or routines. Tested: an empty database, a repeated and a simultaneous run, a changed file, a failed run, wrong rights, and that product tables stay untouched. There is no earlier version to upgrade from.

## 6. Tests
On macOS (Apple M4), Node.js 24.24.0, PostgreSQL 18.7, for the commit in section 7:

| Command | Result |
|---|---|
| `pnpm typecheck`, `pnpm lint` | Pass |
| `pnpm test` | 621 passed |
| `pnpm test:database` | 312 passed |
| `pnpm test:packed` | 2 passed |
| `verify-clean.sh` (clean checkout, SP-001) | 48 passed |
| `pnpm audit` | No known vulnerabilities |

**Found in 2.6:** when two people registered the same address at the same moment, PostgreSQL wrote that address into its own log. The insert now avoids the error, and a test covers it. The README tells Hosts which log settings would also show addresses.

### Timing
`pnpm measure:timing`, 200 answers per row (100 for the repeated registration), one request at a time on the same machine. A second run by the reviewer gave the same picture, with smaller values for wrong codes (0.79, 0.68 and 0.66). "Separation" is the chance that an answer for this address takes longer than one for an unknown address. 0.50 means no difference; near 0 or 1, a single answer is enough to tell them apart.

| Request | Unknown | Pending | Active | Suspended |
|---|---|---|---|---|
| Register | 41.8 ms | 40.7 ms (0.40) | 37.0 ms (**0.11**) | 37.4 ms (**0.12**) |
| Register again within a minute | 36.6 ms | 35.4 ms (0.29) | 36.0 ms (0.38) | 36.3 ms (0.38) |
| Resend | 4.2 ms | 6.1 ms (**0.99**) | 4.7 ms (**0.82**) | 4.6 ms (**0.79**) |
| Wrong code | 3.0 ms | 4.7 ms (**0.98**) | 3.5 ms (**0.88**) | 3.5 ms (**0.87**) |

- **Cause:** status, headers and body are the same, and every path hashes or writes a message. But creating an account, replacing a proof and counting a wrong code need more statements.
- **Meaning:** somebody near the server can probably tell whether an address is registered. Over the internet, differences of 0.5 to 5 ms are harder to see, but they can be averaged. The limits slow this down: 10 registrations and 10 resends per client in 15 minutes, and 30 confirmations per minute.
- **Not measured:** a network, load, another machine.

## 7. CI and tested revision
The [first run](https://github.com/kernovale/identity-module/actions/runs/53174111280) was on `e148933`: `quality`, `compatibility` and `spikes` passed, `database` failed. The tests used more than the 100 connections that PostgreSQL allows by default; the local database allowed 400. The tests now close their pools and use about 65, and the product code did not change. Later runs are in [PR 5](https://github.com/kernovale/identity-module/pull/5).

The `database` job now also runs the packed Host; no existing check was removed. Local results above are for the last code commit, `27bff4f`. Only the timing table was measured earlier, at `8975ccd`.

## 8. Independent reviews
Separate Claude sub-agents, review-only. Details are in the [plan](M2-PLAN.md) and the [SP-008 report](../technical-spikes/SP-008.md#independent-review).

| Part | Reviewed commit | Findings | State |
|---|---|---|---|
| SP-008 | `01cf9a3` and later | No P0 or P1, 7 P2 | Corrected |
| Core | `6cfbe17` | No P0 or P1, 5 P2 | Corrected. Rate limit events belong to M3 |
| Persistence | `449584a` | **2 P1**, 2 P2, 10 P3 | Corrected except one P3 without effect |
| Cryptography, worker, mail | `85b39a0` | No P0 or P1, 1 P2, 9 P3 | Corrected except two tests of low impact |
| HTTP, example | `cb0d821` | No P0 or P1, 2 P2, 15 P3 | Corrected except a few tests of low impact |
| All of M2, by a new reviewer | `43b67a5`, fixes `feaffcd` | No P0 or P1, 1 P2, 6 P3 | Corrected, see below |

The final review found that API and worker accepted an unencrypted connection to a remote database without a warning. Now `sslmode` is required there, by the same rule as for `identity-migrate`. The three P3 were a missing test for start errors, no mention of `defaultRole` for Hosts, and a rare chance failure of the leak search.

The same reviewer checked these fixes and closed all four. Three more P3 came up: `NODE_TLS_REJECT_UNAUTHORIZED=0` switched off the certificate check for PostgreSQL, a malformed URL could avoid the new rule, and this report named an old commit. They are corrected in `27bff4f` and in this file. **No reviewer has seen these last corrections**; tests cover the first two.

Implementer and reviewers share a model family, so they can share blind spots.

## 9. Remaining risks
| Risk | Handling |
|---|---|
| Answer times reveal accounts | Missing item 2 |
| A mail can arrive twice, or up to 10 times when a provider always answers too late | Accepted with SP-008. Only the newest proof works |
| In code mode, a missing key reveals pending addresses (503 instead of 400) until the codes expire | Link mode is the default |
| A stranger can trigger up to five mails an hour to an address | Accepted limit (A7) |
| Middleware and interceptors of the Host can log bodies | README |
| Slow uploads are limited only by Node.js and the proxy | README |
| Not tested: real mail provider, reverse proxy, browser, connection pooler, failover, load, Linux | CI covers Linux. Load and failover are M7 |
| Breached passwords since 2020 are not in the block list | Gate R3 before a release |

## 10. Before M3
1. ES256 passes the SP-005 tests again.
2. Design for familiar devices is accepted.
3. Login needs the same timing decision as item 2.
4. The other M3 gates of the [M1 report](../technical-spikes/M1-REPORT.md#work-that-follows-from-the-decisions): sliding failure window, rate limit events, cookies with `__Host-`.

## 11. Retrospective
- **Worked:** the worker spike before the product code. Its hardest case, a worker with a wrong key, shaped the final design.
- **Worked:** putting deliberate faults into the code. It showed tests that passed for the wrong reason.
- **Worked:** reviews per part. The two P1 in persistence were found before other code depended on it.
- **Did not work:** CI ran only at the end, because nothing was pushed. It then found at once that the tests depended on a local database setting.
- **Did not work:** timing was measured last, although it can change the design.
- **Next:** push early in M3, and measure login timing together with its first implementation.
