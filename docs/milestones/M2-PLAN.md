# M2 Plan: Registration and Activation
**Status:** M2 complete, see the [report](M2-REPORT.md). M2.0 and M2.1 done. The maintainer accepted checkpoints [A](M2-CHECKPOINT-A.md) and B ([SP-008](../technical-spikes/SP-008.md)) on 2027-01-01. M2.2 is complete and reviewed (`6cfbe17`): four P2 and one later P2, all corrected or, for rate limit events, assigned to M3. The maintainer decided the one open question ([A7, number 6](M2-CHECKPOINT-A.md#a7-behaviour-to-settle)). M2.3 is complete and reviewed (`449584a`): two P1, two P2 and ten P3, all corrected except one P3 without effect (a clock fault that no test notices). The maintainer accepted its two additions, see the gates "Default role" and "Startup check of the database role". M2.4 is complete and reviewed (`85b39a0`): no P0 or P1, one P2 and nine P3, all corrected except two missing tests of low impact. The maintainer accepted the one choice that changed a rule ([A9](M2-CHECKPOINT-A.md#a9-decisions-after-the-first-m2-report)). No real mail provider was tested. M2.5 is complete and reviewed (`cb0d821`): no P0 or P1, two P2 and fifteen P3. Both P2 are corrected. Of the P3, one needs no action and a few tests of low impact are missing. The corrections of the last four P3, in the example and the documents, were not reviewed again. M2.6 is complete; the [M2 report](M2-REPORT.md) has the results.

Scope, non-goals and exit criteria follow the [roadmap](../ROADMAP.md). M2 creates no session and logs nobody in. SP-006, SP-007 and ES256 are not part of it.

## Order of work
| Phase | Content | Waits for |
|---|---|---|
| M2.0 | This plan, decision request | – |
| M2.1 | SP-008 | – |
| M2.2 | `identity-core`: account, email, password policy, proofs, use cases, ports, configuration | A1, A3, A6, A7 |
| M2.3 | `identity-prisma`: migration, rights, unit of work, repositories, error mapping | A5, B, ports of M2.2 |
| M2.4 | `identity-node`: Argon2id, blocklist, keys, ciphers, outbox worker, SMTP | A3, B with the SMTP dependency, ports of M2.2 |
| M2.5 | `identity-nestjs` and `examples/nestjs-api` | A6, M2.2 to M2.4 |
| M2.6 | Cross-package tests, CI jobs, security matrix, final review, report | All |

The ports and the migration have one owner. After the ports are fixed, M2.3 and M2.4 touch different packages and can run in parallel.

## Requirements
| Requirement | Accepted when | Phase | Evidence |
|---|---|---|---|
| ACC-001 | Equivalent addresses conflict, also at the same moment. No dot or plus folding. Original form kept | 2.2, 2.3 | Unit, PostgreSQL |
| ACC-002 | Pending for at most 24 h. Expired claims are reclaimed atomically. Activation and default role commit together | 2.2, 2.3 | Unit, PostgreSQL |
| AUTH-001 | Same answer for every kind of address, timing measured. An unknown password is never activated. No login | 2.2, 2.5, 2.6 | Security, end to end |
| EMAIL-001 | One-hour, single-use proof in the fragment. Resend ends the old one. GET changes nothing | 2.2, 2.4, 2.5 | Unit, contract, end to end |
| EMAIL-002 | 10 minutes, 5 attempts, 10 attempts per recipient in any 15 minutes. Mode chosen by the deployment | 2.2, 2.3 | Unit, PostgreSQL |
| PWD-001 | 14, 15, 128 and 129 characters after NFC, no trimming, blocklist, Argon2id, bounded queue | 2.2, 2.4 | Unit, vectors |
| AUTHZ-002 (default role) | Decision A1 | 2.3 | PostgreSQL |
| SEC-001 | Limits hold across replicas and come before hashing | 2.3, 2.5 | PostgreSQL, security |
| SEC-002, SEC-003 | Separate keys, digests only, wrong purpose refused | 2.2, 2.4 | Vectors, negative |
| SEC-004, API-002, API-003 | Strict bodies, size limit, `no-store`, generic errors, unknown routes denied | 2.5 | Contract |
| SEC-005 | Event and message commit with the change. No secrets in logs | 2.3, 2.4 | PostgreSQL, leak search |
| SEC-006 | Database, key or limit failure gives 503 | 2.3 to 2.5 | Fault injection |
| INF-001 to INF-004 | Boundaries hold, startup refuses bad configuration, packed packages work in a separate consumer | All | Contract, smoke test |

## M2 gates
From the [M1 report](../technical-spikes/M1-REPORT.md#work-that-follows-from-the-decisions). A passed M1 spike closes none of them.

| Gate | State | Closed by |
|---|---|---|
| SP-008 | **Closed** | Accepted 2027-01-01 |
| Default role | Done for M2 (A1, A2): `deployRoles`. Activation also refuses a role that lost its mark and judges the role after assigning it. This goes beyond A1; the maintainer accepted it on 2027-01-01 | Tests in 2.2 and 2.3. Runtime refusal is an M6 gate |
| Candidate SQL | Written in 2.3 as decided (A5) | **Closed:** reviewed in 2.3. Changes need a new migration |
| Key provider port | Defined in 2.2 (`VerificationProofs`, `Pseudonyms`, `MessageSealer`) | Port review in 2.2, failure tests in 2.4 (done) |
| Data classification | Decided (A8) | **Closed:** `tests/database/leaks.test.ts` |
| Read committed for every write | Done in 2.3 | Repeatable read tests, lint rule |
| Password length | Done: Core tests, OpenAPI raw limit, HTTP tests | 2.5 |
| Node.js minimum 24.7.0 | Done: root and packages. The Node.js 24 documentation now lists `crypto.argon2` without a warning in a module of stability 2 (stable), checked 2027-01-01 | 2.4 |
| Blocklist file | Done: 122,276 entries, pinned by hash. Email addresses in the source are left out | Tests in 2.4 |
| Prisma engine binary | Pinned by hash in 2.3, a changed one is refused | **Closed:** [installation guide](../INTEGRATION.md#installation-m2), packed Host test |
| Email proof in the fragment | Done | Test from registration to received mail in 2.4 |
| Maintenance role | Done in 2.3: rights and `cleanUp` | Tests in 2.3 |
| Resend interval and email code limit | Decided (A7) | Tests in 2.3 |
| Remediation period | **Closed** (A4). The daily scan starts once it is on `main` | `audit.yml` |
| Startup check of the database role | Added in 2.3, not part of A3: startup refuses a role with more than the runtime rights. The maintainer accepted it on 2027-01-01. M6 must adapt it when runtime may change roles | Tests in 2.3 |
| Host configuration | Decided (A3) | Startup tests in 2.2 to 2.4 |

### Other work assigned to M2
| Work | Source | Phase |
|---|---|---|
| Lint rule against raw string SQL | ASVS V1.2.4 | 2.3 |
| Lint rule against partial unique indexes as Prisma selectors | SP-002, finding 7 | 2.3 |
| Mail header injection tests | ASVS V1.3.11 | 2.4 |
| `security_events` keeps its account columns nullable, for the rate limit events of M3 | Core review | 2.3 |
| Startup check of `trustedProxies`: valid addresses or networks, no network that covers everyone | A3, core review | 2.5 (done) |
| Real races that the in-memory tests of Core cannot show: clock read after the lock, lookup with and without lock, two registrations of an expired address | Core review | 2.3 |
| Timing of a wrong code, of a resend, and of a registration with the email limit open and used up, for known and unknown addresses | Core review | 2.6 |
| Every outage maps to `IdentityUnavailableError`, because Core refunds attempts only for it | Core review | 2.3, 2.4 |
| Role script that takes the gate and refuses `identity.*` on the default role | A2 | 2.3 |

Events for exceeded rate limits are not part of M2. The [M1 report](../technical-spikes/M1-REPORT.md#work-that-follows-from-the-decisions) assigns them to M3.

### Choices made in M2.4
One of them changes an accepted rule: the API starts without mail settings. The maintainer accepted it on 2027-01-02 ([A9](M2-CHECKPOINT-A.md#a9-decisions-after-the-first-m2-report)).

| Choice | Reason |
|---|---|
| The worker reaches the database through a new port, `OutboxQueue`, defined in Core and implemented in `identity-prisma` | `identity-node` must not import Prisma |
| Keys have no end date | SP-005, finding 5: data keys stay until nothing refers to them. It also removes the clock problem that SP-008 left to M2.4 |
| Each key comes with a check value | SP-008 asked for a check against a known value at startup |
| The worker checks the mail settings, the API does not. A3 lists missing ones as a startup refusal | The API sends no mail and then needs no SMTP password |
| The API shows a second fingerprint for comparison with workers | A worker holds only the `outbox` keys, so the full one of A3 cannot match |
| SMTP credentials are required except on localhost | A3 lists them as required |
| Only a refusal that names the recipient is final (5.1.1, 5.1.2, 5.1.3, 5.1.6, 5.1.10; 5.2.1 and 5.2.2 only at RCPT) | Others can be our own fault and must not cost a user the mail. An unknown mailbox without such a code is tried until the message ends |
| The confirmation page may have at most 1,400 bytes | Every encrypted message has one size, 2,048 bytes |
| Default mail texts are English, and a Host can replace them | No requirement names texts or languages |
| `nodemailer` brings its own types, so `@types/nodemailer` is not used | Version 8.0.2 describes an older major version |

### Choices made in M2.5
| Choice | Reason |
|---|---|
| The Host calls `useIdentityHttp(app)`. The start fails without it | NestJS installs its body parser before any module runs. Its errors would repeat parts of the body, and its limit is 100 KiB |
| The body limit is 16 KiB | The longest valid request needs about 14 KiB |
| Validation errors list `field` and `reason` | The error catalog proposed it. Both have fixed values, so nothing of the input is repeated |
| The client address comes from `X-Forwarded-For` and `trustedProxies`, not from Express | One setting, checked at startup |
| Proxy networks larger than /8 (IPv4) or /7 (IPv6) are refused | Two halves of the internet would pass a check for "everyone" only |
| Every request gets its own trace ID. One from the client is ignored | A client could reuse an ID to confuse an investigation |
| Unknown paths and methods answer 404, not 405 | The error catalog has no 405 |
| `ajv` 8.21.0 and `yaml` 2.9.1 as development dependencies of the repository | The contract tests compare real answers with the OpenAPI file. No package ships them |
| `identity-core` is a peer dependency of the three adapters | With two copies, Core and adapters do not recognise each other's errors: 503 became 500 |
| A database that takes no connections (SQLSTATE 55000) is an outage | Found by the HTTP tests: it gave 500 instead of 503 |

## Risks
| Risk | Response |
|---|---|
| A stranger's password is activated (pre-hijacking) | Confirmation needs the original password or a new one. Own test group, own reviewer |
| Responses or timing reveal accounts | Hash on every registration, equal writes on resend, same answer. Register, resend and confirm take a minimum time ([A9](M2-CHECKPOINT-A.md#a9-decisions-after-the-first-m2-report)). Timing is measured and reported, not claimed equal. Open parts and their gates: [report](M2-REPORT.md#9-remaining-risks) |
| Hashing used to exhaust the server | Limits first, then a bounded queue |
| Email codes can be guessed or blocked by a stranger | Link is the default, limits, risk stated to Hosts ([A6](M2-CHECKPOINT-A.md#a6-http-contract)). A missing code key reveals accounts: [report](M2-REPORT.md#9-remaining-risks) |
| Duplicate emails | Accepted and documented |
| Prisma CLI and engine binary outside the lockfile | Overrides, pinned hash, tests |
| New runtime dependency for SMTP | `nodemailer` 11.4.1 approved (B2) |
| Implementer and reviewers share a model family | Objective tests, deliberate faults, human review |

## Review
Separate reviewer sub-agents, review-only: SP-008 and this plan, then core, persistence, cryptography and worker, HTTP and tests, and one final review of the exact release candidate commit.
