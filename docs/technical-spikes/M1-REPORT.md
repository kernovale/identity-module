# M1 Report: Architecture and Risk Validation

**Status: technical work complete, waiting for maintainer decisions.** M2 must not start before the decisions marked "before M2" are made.

## Exit criteria
The [roadmap](../ROADMAP.md) asks for the following.

| Criterion | State | Evidence |
|---|---|---|
| SP-001 to SP-005 | Pass | [SP-001](SP-001.md), [SP-002](SP-002.md), [SP-003](SP-003.md), [SP-004](SP-004.md), [SP-005](SP-005.md) |
| Real PostgreSQL tests | Pass | PostgreSQL 18.7, locally and in CI |
| Packed export smoke test | Pass | SP-001, repeated in every CI run |
| Migration ownership, lock order, KDF baseline | Proposed | [Contract gates](M1-CONTRACT-GATES.md) |
| Configuration and DTO freeze | Proposed, not frozen | [Contract gates](M1-CONTRACT-GATES.md) |
| Initial ASVS mapping | Proposed, 13 gaps | [ASVS map](../security/ASVS_5.0.0_MAPPING.md) |
| Plan for remaining spikes | Done | [Contract gates](M1-CONTRACT-GATES.md#plan-for-the-remaining-spikes) |
| Missing M0 lint, test and CI | Done | Root scripts, CI job `quality` |

## Verification
[CI run 53035618675](https://github.com/kernovale/identity-module/actions/runs/53035618675) on commit `d8ad6b7` passes in all three jobs: `quality`, `compatibility` and `spikes`, on `ubuntu-24.04` x64 with Node.js 24.24.0 and PostgreSQL 18.7. The same suites pass on macOS arm64. Later commits change documents only. Earlier versions of the concurrency suite were repeated locally without a flaky result.

| Suite | Tests | What it covers |
|---|---:|---|
| Root | 33 | Every boundary rule and Core lint restriction reports a violation |
| SP-001 | 48 checks | Clean install, builds, packages, isolated pnpm and npm consumers |
| SP-002 | 40 | Migrations, recovery, drift, rights |
| SP-003 | 58 | Races, lock order, constraints, error mapping |
| SP-004 | 28 | Argon2id, password limits, hashing gate |
| SP-005 | 76 | Tokens, encryption, digests, rotation |

`pnpm audit` reports no known vulnerabilities at the root and in the SP-002 to SP-005 workspace. The SP-001 workspace still pins the older Prisma CLI tree with the two advisories recorded there.

## Decisions for the maintainer
Recommendations are ours. None is applied to an approved document.

| # | Decision | Recommendation | Needed |
|---|---|---|---|
| 1 | Migration ownership, roles and drift checks | Accept the SP-002 proposal | Before M2 |
| 2 | Lock order, authorization gate and error mapping | Accept the SP-003 rules | Before M2 |
| 3 | Argon2id implementation and limits | `node:crypto`, minimum Node.js 24.7.0, limits from SP-004 | Before M2 |
| 4 | Password blocklist source, licence and updates | No recommendation yet; needs a licence check | Before M2 |
| 5 | Prisma CLI for migrations | Accept with the two overrides, and pin the engine binary | Before M2 |
| 6 | Email proof in links | Always use the URL fragment (gap G13) | Before M2 |
| 7 | RSA key size | 3072 bits (gap G4) | M3 |
| 8 | NestJS 11 | Keep for V1.0, and plan the move to 12. No official end date for 11 was found. It still gets releases (11.2.16 on 2026-12-29), but the third-party [endoflife.date](https://endoflife.date/nestjs) lists active support as ended on 2026-08-27 | Before M2 |
| 9 | Password failure window | Sliding, because PWD-002 reads "5 in 15 minutes" | M3 |
| 10 | MFA and ASVS level 2 | Level 2 only for Hosts that set `REQUIRED` (gap G1) | M4 |
| 11 | TOTP window | Keep one step and document the deviation (gap G2) | Before SP-007 |
| 12 | HTTP contract changes | Accept the table in the contract gates | Per milestone |
| 13 | Remaining ASVS gaps | G3, G5 to G12 as recommended in the map | Per gap |
| 14 | Which process holds the maintenance role that deletes expired data | A scheduled job of the Host with its own credentials | Before M2 |
| 15 | Permission code characters | Lower case, digits and underscores, as in the OpenAPI draft | Before M2 |
| 16 | Product role can take the authorization lock and block role changes | Accept, because the product is trusted. The effect is delay, but that includes removing a role or permission. Account suspension does not use this lock | Before M2 |
| 17 | Lockout level reset | Reset after a completed login, including MFA when required, and after a password reset (PWD-002, PWD-003) | M3 |
| 18 | Fixed rate windows allow twice the budget at a boundary | Accept for request budgets. Measure the 60-second email resend from the last send instead. Use sliding limits for guessing codes, where 10 attempts could become 20 | Before M2 |
| 19 | Grant for TOTP setup and confirmation | One of the two options in the contract gates | Before M4 |

## Independent review
Three separate Claude sub-agents reviewed in review-only mode. None took part in the implementation.

| Round | Commit | Scope | Outcome |
|---|---|---|---|
| First | `fea966d` | SP-002, SP-003 | One P1, eight P2, nine P3 |
| First | `fea966d` | SP-004, SP-005, tooling, ASVS map | No P0 or P1, nine P2, nine P3 |
| Second | `c68a6a1` | SP-002, SP-003 | P1 confirmed fixed. No new P0 to P2, eleven P3 |
| Second | `c68a6a1` | SP-004, SP-005, tooling, ASVS map, gates | No P0 or P1, two P2 and five P3 |
| Final | `bafbb3f` | All of M1, by a third reviewer | No P0 or P1, five P2 and six P3 |
| Final, repeated | `22329fe` | The fixes, by the same third reviewer | Earlier findings fixed. No P0 or P1, two P2 and four P3 |

The P1 was a wrong error class: an exhausted connection pool and a connection lost at `COMMIT` were reported as 500 instead of 503. It is fixed and tested, and a lost `COMMIT` is now reported as an unknown outcome.

The two P2 of the second round were in the contract gates: the grant did not bind a new email address, and the CSRF and refresh rows contradicted each other. Both are corrected.

The final review found that the outbox accepted an encrypted payload without nonce or tag, that grants for administration bound too little, that the CSRF rule blocked normal reads, that the cited CI run was outdated, and that some decisions were missing here. The repeated review confirmed the fixes.

Its two new P2 were also proposals: a grant for setting up TOTP could be used to disable it, and the effect of fixed rate windows was understated. These and the four P3 are corrected. **No reviewer has seen these last corrections.** They change two CHECK constraints, one test and proposal text.

Other changes caused by the review: narrower database rights, a clock read after the lock, key and policy checks at startup, separate retirement rules for data keys, boundary tests that identify the rule, and corrected performance claims.

Implementers and reviewers share a model family, so shared blind spots are possible. This does not replace the maintainer's review.

## Known limits of M1
- All spike code is experimental. None of it is in `packages/`, which still export nothing.
- Not tested: managed PostgreSQL, connection poolers, failover, load, a secret manager, Windows.
- Nothing here verifies a product requirement. Every result in the security matrix stays pending.
- Open items of each spike are in its "Limitations" section.
- ESLint is configured. Prettier and coverage are not.
