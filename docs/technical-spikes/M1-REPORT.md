# M1 Report: Architecture and Risk Validation

**Status: technical work complete and all 19 decisions made.** The two tests due before M2 pass: NestJS 12 replaces 11, and the authorization gate is a locked row. Remaining work is [listed](#work-that-follows-from-the-decisions). Merging needs the maintainer.

## Exit criteria
The [roadmap](../ROADMAP.md) asks for the following.

| Criterion | State | Evidence |
|---|---|---|
| SP-001 to SP-005 | Pass | [SP-001](SP-001.md), [SP-002](SP-002.md), [SP-003](SP-003.md), [SP-004](SP-004.md), [SP-005](SP-005.md) |
| Real PostgreSQL tests | Pass | PostgreSQL 18.7, locally and in CI |
| Packed export smoke test | Pass | SP-001, repeated in every CI run |
| Migration ownership, lock order, KDF baseline | Approved | [Contract gates](M1-CONTRACT-GATES.md) |
| Configuration and DTO freeze | Direction approved. Each slice freezes its own DTOs | [Contract gates](M1-CONTRACT-GATES.md) |
| Initial ASVS mapping | 13 gaps decided; the other rows are still proposed | [ASVS map](../security/ASVS_5.0.0_MAPPING.md) |
| Plan for remaining spikes | Done | [Contract gates](M1-CONTRACT-GATES.md#plan-for-the-remaining-spikes) |
| Missing M0 lint, test and CI | Done | Root scripts, CI job `quality` |

## Verification
CI [run 53116512884](https://github.com/kernovale/identity-module/actions/runs/53116512884) on commit `ac814e5` passes in all three jobs: `quality`, `compatibility` and `spikes`, on `ubuntu-24.04` x64 with Node.js 24.24.0 and PostgreSQL 18.7. It covers NestJS 12 and the locked row. The next commit adds the isolation level and one SP-003 test; its CI result is on the pull request. All suites pass on macOS arm64. Earlier versions of the concurrency suite were repeated locally without a flaky result.

| Suite | Tests | What it covers |
|---|---:|---|
| Root | 33 | Every boundary rule and Core lint restriction reports a violation |
| SP-001 | 48 checks | Clean install, builds, packages, isolated pnpm and npm consumers |
| SP-002 | 58 | Migrations, recovery, drift, rights, permission codes |
| SP-003 | 61 | Races, lock order, constraints, error mapping |
| SP-004 | 28 | Argon2id, password limits, hashing gate |
| SP-005 | 76 | Tokens, encryption, digests, rotation |

`pnpm audit` reports no known vulnerabilities at the root and in the SP-002 to SP-005 workspace. The SP-001 workspace still pins the older Prisma CLI tree with the two advisories recorded there.

## Maintainer decisions
The maintainer decided all 19 items one by one on 2027-01-01. Policy changes are in the specifications and ADRs. Interface changes enter the OpenAPI draft with the slice that implements them.

| # | Topic | Decision | Needed |
|---|---|---|---|
| 1 | Migration ownership, roles, drift checks | SP-002 proposal: SQL is authoritative, the Host pipeline runs it, separate roles. The candidate columns are the starting point, reviewed per slice | Before M2 |
| 2 | Lock order, authorization gate, error mapping | SP-003 rules. No automatic retry when the commit outcome is unknown. Item 16 changes how the gate is built | Before M2 |
| 3 | Argon2id and password length | `node:crypto`, minimum Node.js 24.7.0, limits from SP-004. Raw API limit 2048; Core checks 15–128 after NFC | Before M2 |
| 4 | Password blocklist | Ship the entries of 15 or more characters from the [Pwdb](https://github.com/ignis-sec/Pwdb-Public) top 10 million, with source, version, hash and MIT notice. Also block Host product words and the user's email. The Host can replace the list. Updates go through a normal PR | Before M2 |
| 5 | Prisma CLI for migrations | Use it, with the two overrides. Pin the engine binary by version and hash | Before M2 |
| 6 | Email proof in links | Always in the URL fragment. The confirmation page needs JavaScript | Before M2 |
| 7 | Access token signature | **ES256 instead of RS256.** Changes SES-001, SEC-002 and ADR 0005. We had recommended RSA 3072 | M3 |
| 8 | NestJS version | Test 12 first. Use it if the compatibility tests pass, otherwise stay on 11. **Result: 12.8.0 passes all 48 checks and is used** | Before M2 |
| 9 | Password failure window | Sliding: five failures in any 15 minutes | M3 |
| 10 | MFA mode | The Host must choose a mode, or startup fails. Only `REQUIRED` meets ASVS V6.3.3 | M4 |
| 11 | TOTP window | Keep one step either side and record the deviation from ASVS V6.5.5 | Before SP-007 |
| 12 | HTTP contract changes | The whole table in the [contract gates](M1-CONTRACT-GATES.md#http-contract) | Per milestone |
| 13 | Remaining ASVS gaps | As recorded in the [ASVS map](../security/ASVS_5.0.0_MAPPING.md#gap-decisions). Familiar devices get their own password failure count, designed in M3 | Per gap |
| 14 | Deleting expired data | A scheduled Host job with its own database role. The runtime role cannot delete accounts, sessions or security events | Before M2 |
| 15 | Permission codes | Lower case, digits and underscores, at least three dot-separated segments | Before M2 |
| 16 | Authorization gate | Lock a fixed row in the identity schema instead of an advisory lock, so the product role cannot take it. Test before M2. **Result: passes** | Before M2 |
| 17 | Lockout level reset | After a completed login, including MFA when required, and after a password reset. A correct password alone resets nothing, a password reset never clears MFA counts, and a login on a familiar device clears only that device's count | M3 |
| 18 | Rate windows | Fixed for ordinary requests, sliding for guessing codes, and 60 seconds from the last send for email | Before M2 |
| 19 | Grant for TOTP setup | One grant, at setup. The pending setup authorizes its own confirmation | Before M4 |

### Work that follows from the decisions
Done on 2027-01-01: the SP-001 checks with NestJS 12 (8), the locked row as gate with its tests (16), and the three-segment permission pattern in the OpenAPI draft and the candidate SQL (15). Still open:

| Work | From | Due |
|---|---|---|
| Build and test the rules for the [default role](M1-CONTRACT-GATES.md#default-role-and-the-gate): account lock only, no `identity.*` permission | 16 | M2 |
| Raise the raw password limit in the OpenAPI draft, and the root `engines` minimum to Node.js 24.7.0 | 3 | M2 |
| Build and test the maintenance role and its job, starting with the M2 tables | 14 | M2 |
| Build the 60-second resend interval, and the sliding limit for email codes if M2 includes them | 18 | M2 |
| Build the blocklist file, and test the pinned engine binary | 4, 5 | M2 |
| [SP-008](README.md), the outbox worker | Roadmap | Before M2 outbox work |
| Repeat the SP-005 signature, key and attack tests with ES256 | 7 | Before M3 |
| Design and test familiar devices, the password failure window and the level reset | 9, 13, 17 | M3 |
| Write the HTTP table into the OpenAPI draft | 12 | M3 to M5 |
| Require an explicit MFA mode at startup. Remove the grant from TOTP confirmation in the OpenAPI draft, and add the pending setup columns | 10, 19 | M4 |

Pwdb was last updated in July 2020, so recent breaches are missing and ASVS V6.2.12 stays a gap for the built-in list. The MIT licence is what its author states, not a legal review. Check it before public distribution.

## Independent review
Five separate Claude sub-agents reviewed in review-only mode. None took part in the implementation.

| Round | Commit | Scope | Outcome |
|---|---|---|---|
| First | `fea966d` | SP-002, SP-003 | One P1, eight P2, nine P3 |
| First | `fea966d` | SP-004, SP-005, tooling, ASVS map | No P0 or P1, nine P2, nine P3 |
| Second | `c68a6a1` | SP-002, SP-003 | P1 confirmed fixed. No new P0 to P2, eleven P3 |
| Second | `c68a6a1` | SP-004, SP-005, tooling, ASVS map, gates | No P0 or P1, two P2 and five P3 |
| Final | `bafbb3f` | All of M1, by a third reviewer | No P0 or P1, five P2 and six P3 |
| Final, repeated | `22329fe` | The fixes, by the same third reviewer | Earlier findings fixed. No P0 or P1, two P2 and four P3 |
| Decisions | `28bbe9e` | The recorded decisions, by a fourth reviewer. Documents only | No P0 or P1, six P2 and eight P3 |
| Retests | `ac814e5` | NestJS 12, the locked row and the corrected documents, by a fifth reviewer | No P0 or P1, two P2 and three P3 |

The P1 was a wrong error class: an exhausted connection pool and a connection lost at `COMMIT` were reported as 500 instead of 503. It is fixed and tested, and a lost `COMMIT` is now reported as an unknown outcome.

The two P2 of the second round were in the contract gates: the grant did not bind a new email address, and the CSRF and refresh rows contradicted each other. Both are corrected.

The final review found that the outbox accepted an encrypted payload without nonce or tag, that grants for administration bound too little, that the CSRF rule blocked normal reads, that the cited CI run was outdated, and that some decisions were missing here. The repeated review confirmed the fixes.

Its two new P2 were also proposals: a grant for setting up TOTP could be used to disable it, and the effect of fixed rate windows was understated. These and the four P3 are corrected. **No reviewer has seen these last corrections.** They change two CHECK constraints, one test and proposal text.

The review of the decisions found documents that did not follow them yet, missing follow-up work and unclear reset rules. All findings are corrected, and the fifth reviewer checked that commit.

The fifth reviewer found that the gate fails silently when the database defaults to repeatable read. A test reproduced it, and every transaction now sets read committed. All findings are corrected, and the maintainer decided the open question about the [default role at activation](M1-CONTRACT-GATES.md#default-role-and-the-gate). No reviewer has seen these corrections.

Other changes caused by the review: narrower database rights, a clock read after the lock, key and policy checks at startup, separate retirement rules for data keys, boundary tests that identify the rule, and corrected performance claims.

Implementers and reviewers share a model family, so shared blind spots are possible. This does not replace the maintainer's review.

## Known limits of M1
- All spike code is experimental. None of it is in `packages/`, which still export nothing.
- Not tested: managed PostgreSQL, connection poolers, failover, load, a secret manager, Windows.
- Nothing here verifies a product requirement. Every result in the security matrix stays pending.
- Open items of each spike are in its "Limitations" section.
- ESLint is configured. Prettier and coverage are not.
