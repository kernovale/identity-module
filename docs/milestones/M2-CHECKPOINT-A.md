# M2 Checkpoint A: Decisions needed
**Status: waiting for the maintainer.** Nothing here is approved. Each item has a recommendation; "accept all recommendations" is a valid answer. Work that depends on an item waits for it.

| # | Question | Recommendation | Blocks |
|---|---|---|---|
| [A1](#a1-check-the-default-role-again-at-activation) | Check the default role again at activation? | Yes. Refuse the activation with 503 | Activation |
| [A2](#a2-keep-administration-rights-out-of-the-default-role) | Refuse `identity.*` permissions on the default role at runtime? | Yes, as an M6 gate | M6 only |
| [A3](#a3-host-configuration) | Accept the configuration table? | Yes, with fixed ranges | Core, startup |
| [A4](#a4-start-of-the-remediation-period) | When do the 7, 30 and 90 days start? | When the finding is first known to us, with a daily scan | Release policy |
| [A5](#a5-schema) | Accept the M2 schema? | Yes, 13 tables | Persistence |
| [A6](#a6-http-contract) | Accept the M2 HTTP contract? | Yes | Core, HTTP |
| [A7](#a7-behaviour-the-specifications-leave-open) | Settle five open behaviours? | As listed | Core |
| [A8](#a8-data-classification) | Accept the data classification? | Yes | M2 exit |

## A1. Check the default role again at activation
**Context.** Startup refuses a default role with an `identity.*` permission. The role can change afterwards while replicas run. Every new account would then become an administrator.

| Option | Consequence |
|---|---|
| **Check again, refuse the activation (recommended)** | One more query per activation. Nothing is committed, the proof stays valid, the user gets 503 and an operational event is raised. Registration stops until the role is fixed |
| Check again, activate without the role | Users get in, but without the intended rights. Nothing in M2 repairs them later |
| Startup check only | No cost, but the gap stays |

A role change that commits at the same moment as an activation can still slip through, because activation does not take the gate (decided in M1). A2 closes this.

**Accepted when** a test adds `identity.*` to the role after startup and activation then returns 503, leaves the account pending, and succeeds with the same proof after the role is fixed. As decided in M1, a retired role does not stop activation and grants nothing.

## A2. Keep administration rights out of the default role
**Context.** In M6, administrators can change role permissions at runtime.

| Option | Consequence |
|---|---|
| **Refuse the change under the gate (recommended)** | Administrators must use another role. Core must know the default role from its configuration |
| Warn only | A1 then blocks all registrations after a mistake |

**Accepted when**, in M6, tests show that adding `identity.*` to the default role is refused, also with two simultaneous changes, and that the deployment script for roles takes the gate and applies the same rule. M2 only records this gate.

## A3. Host configuration
**Context.** M1 left this table open. Without ranges, a Host can silently weaken a security rule.

**Form.** One typed object. `createIdentity` copies and freezes it, checks everything and reports every problem at once, without secret values. Unknown fields are refused. Core never reads the environment.

| Setting | Default | Allowed | Startup refuses |
|---|---|---|---|
| Verification mode | `LINK` | `LINK` or `OTP` | Anything else. Callers can never choose |
| Link lifetime | 1 h | 5 min to 1 h | Longer than the pending lifetime |
| Pending lifetime | 24 h | 1 to 24 h | |
| Email code lifetime, attempts | 10 min, 5 | 1 to 10 min, 1 to 5 | |
| Code attempts per recipient | 10 in 15 min, sliding | 1 to 10 | |
| Time between emails, emails per hour | 60 s, 5 | 60 s to 1 h, 1 to 5 | |
| Registration per IP | 10 in 15 min | 1 to 30 | |
| Resend per IP (new, see A7) | 10 in 15 min | 1 to 30 | |
| Confirmation per IP (new, see A7) | 30 per min | 1 to 60 | |
| Password length, Argon2id | 15 to 128, SP-004 values | Fixed in M2 | |
| Parallel hashes, queue, wait | 1, 8, 2 s | 1 to 3, 0 to 32, 0.1 to 5 s | |
| Product words | None | At least one, 4 characters or more | Missing or empty |
| Blocklist provider | Built-in | Any implementation of the port | Provider not ready |
| Default role | None | A role code | Missing, retired, or with `identity.*` |
| Confirmation page | None | Absolute HTTPS URL without query or fragment | Missing in `LINK` mode. HTTP only for localhost |
| Trusted proxies | None | Explicit choice, including "none" | Not chosen |
| Key rings | None | Outbox, rate-limit identifier, and email code in `OTP` mode | Missing, wrong size, shared between purposes, not exactly one active |
| Outbox worker | [SP-008](../technical-spikes/SP-008.md#proposed-rules) | Lease at least twice the timeout | Unbounded values |

Only the three per-IP limits may be weaker than the specification, because many users can share one address.

**Replicas.** All processes need the same policy and keys.

| Option | Consequence |
|---|---|
| **Expose a fingerprint (recommended)** | Policy values and key IDs are hashed, never key material. The Host compares replicas in its health checks. Rolling changes still work |
| Store it in the database and refuse a mismatch | Strict, but blocks every rolling change |
| Documentation only | A mismatch goes unnoticed |

**Accepted when** a startup test covers every refusal in the table, changing the input object later has no effect, and two different policies give different fingerprints.

## A4. Start of the remediation period
**Context.** Critical 7, High 30 and Medium 90 days are decided, the start is not (ASVS V15.1.1).

| Option | Consequence |
|---|---|
| Publication of the advisory | Strictest. Time can pass before we could know |
| **First record in our repository: scan, report or notice (recommended)** | Can be proven. Needs a daily scan, or the start could be delayed for ever |
| Availability of a fix | Easy to meet, but a Critical finding without a fix would have no deadline |

Recommended details: the period ends with the fix on `main`, and after the first release with a published version. Without an upstream fix, the same deadline applies to a mitigation or an accepted exception with an end date. Severity is the higher of the advisory and our own assessment.

**Accepted when** the release policy says this and a scheduled daily audit runs in CI.

## A5. Schema
**Context.** The [SP-002 SQL](../../spikes/sp-002/identity/prisma/migrations/20270101000000_identity_init/migration.sql) is the starting point. M2 creates only what it uses. Later milestones add their tables, columns and values.

**Tables:** `accounts`, `account_email_claims`, `password_credentials`, `security_action_tokens`, `roles`, `permissions`, `account_roles`, `role_permissions`, `authorization_gate`, `rate_limit_buckets`, `security_events`, `outbox_messages`, and one new table.

| Change to the candidate | Reason |
|---|---|
| `account_email_claims`: only `CURRENT`, no change request. A claim is either verified or has an expiry, never both or neither | Email change is M5. The candidate allows an unverified claim that never expires |
| `security_action_tokens`: only the purpose `EMAIL_VERIFICATION`, no change request | M4 and M5 add theirs |
| `security_action_tokens`: new `handle_digest`, required for `OTP`, unique | **The candidate cannot find a code:** six digits are not unique, and nothing stores the challenge token from the OpenAPI draft |
| New table `rate_limit_attempts`: scope, identifier digest, recent attempt times, expiry | The sliding window decided in M1 cannot be stored in a bucket with one count |
| `outbox_messages`: `CANCELLED`, payload removed in every final state, fixed error codes | [SP-008](../technical-spikes/SP-008.md#findings), needs Checkpoint B |
| `authorization_gate` is included | The deployment script that creates roles must take it |

**Rights.** Runtime keeps the SP-002 rights for these tables. A new maintenance role deletes expired proofs after 24 h, finished messages after 7 days, old buckets, accounts that never activated, and security events after 90 days. It cannot read hashes, digests or payloads.

**Reclaiming an expired registration** needs no delete right: runtime marks the old account `DELETED`, removes its claim and credential, and creates a new account in the same transaction.

| Option | Consequence |
|---|---|
| **Only the M2 tables (recommended)** | Later migrations add columns to three tables |
| All 23 candidate tables now | Freezes tables that no code has used |

**Accepted when** the migration matches this list, clean and repeated deploys pass, the catalog fingerprint is checked in CI, and rights tests cover all three roles.

## A6. HTTP contract
Paths and success codes stay as in the [draft](../api/openapi.v1.yaml). All responses send `no-store`.

| Endpoint | Body | Result |
|---|---|---|
| `POST /auth/register` | `email`, `password` | 202 |
| `POST /auth/email-verification/resend` | `email` | 202 |
| `POST /auth/email-verification/confirm` | One of the four variants below | 204, no login |

**Confirmation body.** The draft makes `password`, `newPassword` and `verificationAction` optional, so it accepts contradictory requests. Proposal: four named, closed schemas.

| `verificationAction` | Proof | Password field |
|---|---|---|
| `CONFIRM_EXISTING_CREDENTIAL` | `proofToken`, or `challengeToken` and `code` | `password` |
| `RESTART_REGISTRATION` | `proofToken`, or `challengeToken` and `code` | `newPassword` |

`verificationAction` becomes required. A proof of the mode the deployment does not use is refused. Raw password limit: 2048, as decided in M1.

| Situation | Answer |
|---|---|
| Malformed input, or new password too short, too long or blocked | 400 `VALIDATION_FAILED` |
| Proof wrong, expired, used, replaced, or too many attempts | 400 `INVALID_CHALLENGE`, always identical |
| Proof valid, original password wrong | 400 `AUTHENTICATION_FAILED`, so the page can offer a restart. Only the mailbox owner can see this. Counts as an attempt |
| IP limit reached | 429 |
| Recipient limit reached | Same 202 or 400 as otherwise, because 429 would show that the address is in use |
| Hash queue full, database or key missing, A1 | 503 |

**Email codes.** The client needs a `challengeToken` in `OTP` mode.

| Option | Consequence |
|---|---|
| **Return it in the 202 body of register and resend, always (recommended)** | Unknown addresses get a random token of the same form, which then fails like a wrong code. Adds an optional response field |
| Send it only by email | The mail then contains a link and a code, and the code adds nothing |
| Leave EMAIL-002 out of M2 | Less work, but changes the approved scope |

**Accepted when** contract tests compare real responses with the OpenAPI file for every row, and the responses for new, pending, active, suspended and unknown addresses are identical in status, headers and shape.

## A7. Behaviour the specifications leave open
| # | Question | Recommendation | Alternative |
|---|---|---|---|
| 1 | Someone registers an address that is already pending | Keep the first password and treat it as a resend. The mailbox owner can always restart | Replace the password: whoever registers last wins |
| 2 | Someone registers an active address | Send a notice without a proof, within the same email limits. The owner learns of it, and both paths do similar work | Send nothing: simpler, but easier to measure and confusing for a real user |
| 3 | From when do the 60 seconds count? | From the commit that queues the email. A refused resend keeps the previous proof valid | From the delivery: the API would depend on the worker |
| 4 | Limits for resend and confirm are missing in SEC-001 | Resend 10 per 15 min and confirm 30 per min, per IP. Confirm also starts a password hash | No limit: lets anyone fill the hash queue |
| 5 | What does "block product words and the email" mean for 15 characters or more? | Remove every product word, the address and its local part, ignoring case. Refuse if fewer than 8 characters remain | Exact match: almost never applies. Any occurrence: refuses good long passphrases |

Known limit of 3: a stranger who knows an address can trigger up to five emails an hour and replace the link each time. After the fifth, the last link stays valid.

**Accepted when** each row has a test for the chosen behaviour.

## A8. Data classification
For ASVS V14.1.1. Later milestones add their data.

| Class | Data in M2 | Protection | Kept |
|---|---|---|---|
| Secret, never stored | Password, link proof, email code, challenge token | Memory only. Never in logs, errors, events or URLs, except the link proof in the fragment | Request |
| Secret, stored protected | Password hash | Argon2id. Never leaves persistence except to verify | Until replaced or deleted |
| | Proof and code digests | SHA-256, or HMAC for codes | 24 h after expiry |
| | Email payload | AES-256-GCM, bound to the message | Until sent, replaced or expired |
| | Encryption and HMAC keys | Host secret store, never in the database | Rotation rules of SP-005 |
| Personal | Email address, original and normalized | Identity schema only. Never in logs or event metadata | Until deletion, or 24 h if never verified |
| | IP address and email as limit identifiers | HMAC only | Until the window ends |
| Internal | Account ID, status, roles, security events | Role rights. No personal data in event metadata | Events 90 days |
| Public | Role and permission codes, configuration without keys | None | |

**Accepted when** the maintainer has reviewed the table and a test searches database rows, logs and responses for the secrets of a full registration.
