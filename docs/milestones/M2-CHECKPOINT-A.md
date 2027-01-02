# M2 Checkpoint A: Decisions
**Status: accepted.** The maintainer accepted all recommendations A1 to A8 on 2027-01-01. The specifications, ADRs, data model and OpenAPI draft contain the rules. This document stays the reference for the configuration ranges (A3), the rights table (A5) and the data classification (A8), and keeps the options and reasons. "Accepted when" lists the tests that still have to pass.

| # | Question | Recommendation | Blocks |
|---|---|---|---|
| [A1](#a1-check-the-default-role-again-at-activation) | Check the default role again at activation? | Yes. Refuse the activation with 503 | Activation |
| [A2](#a2-keep-administration-rights-out-of-the-default-role) | Refuse `identity.*` permissions on the default role at runtime? | Yes, with a mark in the M2 schema | Schema, role script, startup. Runtime refusal is an M6 gate |
| [A3](#a3-host-configuration) | Accept the configuration table? | Yes, with fixed ranges | Core, startup |
| [A4](#a4-start-of-the-remediation-period) | When do the 7, 30 and 90 days start? | When we first receive or find it, with a daily scan | Release policy |
| [A5](#a5-schema) | Accept the M2 schema? | Yes, 13 tables | Persistence |
| [A6](#a6-http-contract) | Accept the M2 HTTP contract? | Yes | Core, HTTP |
| [A7](#a7-behaviour-to-settle) | Settle these behaviours? Number 3 amends an M1 decision | As listed | Core |
| [A8](#a8-data-classification) | Accept the data classification? | Yes | M2 exit |

## A1. Check the default role again at activation
**Context.** Startup refuses a default role with an `identity.*` permission, but the role can change while replicas run. Rights are read from the database on every request, so such a change makes **every account that already has the role** an administrator at once, and every account activated later too.

This item only protects later activations. Accounts that already hold the role are protected by A2, and in M2 by the missing right to change roles at runtime (A5).

| Option | Consequence |
|---|---|
| **Check again, refuse the activation (recommended)** | One more query per activation. The activation is not committed, the reserved attempts of the proof and the recipient are given back, the user gets 503 and an operational event is raised. Registration stops until the role is fixed |
| Check again, activate without the role | Users get in, but without the intended rights. Nothing in M2 repairs them later |
| Startup check only | No cost, but the gap stays |

**Limits that remain.** A role change that commits at the same moment as an activation can slip through, because activation does not take the gate (decided in M1). During a rollout, replicas can name different default roles; each checks its own.

**Accepted when** a test adds `identity.*` to the role after startup and activation then returns 503, leaves the account pending, and succeeds with the same unexpired proof after the role is fixed. As decided in M1, a role retired at runtime does not stop activation and grants nothing.

## A2. Keep administration rights out of the default role
**Context.** In M6, administrators can change role permissions at runtime. One wrong change would turn all holders of the default role, possibly every user, into administrators.

| Option | Consequence |
|---|---|
| **Mark default roles in the database and refuse the change under the gate (recommended)** | Administrators must use another role. The mark is needed because, during a rollout, one replica does not know the default role of another. The deployment script sets it. It removes it only when no replica uses the role and **no account holds it**, because otherwise a former default role could make all its holders administrators |
| Warn only | **Does not fail safe.** All existing holders become administrators immediately. A1 only stops further activations |

Until M6, only a deployment script can change roles. In M2 that script takes the gate and refuses `identity.*` on a marked role. Startup refuses a default role without the mark.

**Accepted when**, in M2, the script refuses such a change, also for a former default role that accounts still hold, and refuses to remove that mark. In M6, tests show that the runtime refuses it too, also with two simultaneous changes and while two roles are marked.

## A3. Host configuration
**Context.** M1 left this table open. Without ranges, a Host can silently weaken a security rule.

**Form.** One typed object. `createIdentity` copies and freezes it, checks everything and reports every problem at once, without secret values. Unknown fields are refused. Core never reads the environment.

| Setting | Default | Allowed | Startup refuses |
|---|---|---|---|
| Verification mode | `LINK` | `LINK` or `OTP` | Anything else. Callers can never choose |
| Link lifetime | 1 h | 5 min to 1 h. Never beyond the end of the pending registration | |
| Pending lifetime | 24 h | 1 to 24 h | |
| Email code lifetime | 10 min | 1 to 10 min | |
| Attempts per proof, link or code | 5 | 1 to 5 | |
| Code attempts per recipient | 10 in 15 min, sliding | 1 to 10 | |
| Time between emails, emails in any hour | 60 s, 5 | 60 s to 1 h, 1 to 5 | |
| Registration per IP | 10 in 15 min | 1 to 30 | |
| Resend per IP (new, see A7) | 10 in 15 min | 1 to 30 | |
| Confirmation per IP (new, see A7) | 30 per min | 1 to 60 | |
| Password length, Argon2id | 15 to 128, SP-004 values | Fixed in M2 | |
| Parallel hashes, queue, wait | 1, 8, 2 s | 1 to 2, 0 to 8, 0.1 to 2 s, as approved in M1 | |
| Product words | None | At least one, 4 characters or more | Missing or empty |
| Blocklist provider | Built-in | Any implementation of the port | Provider not ready |
| Default role | No role | Optional role code | If set: role does not exist, is not marked as default (A2), is retired, or has `identity.*` |
| Confirmation page | None | Absolute HTTPS URL without query or fragment | Missing in `LINK` mode. HTTP only for localhost |
| Mail sender, SMTP host and credentials | None | TLS with certificate check. Plaintext only for localhost | Missing |
| Trusted proxies | None | Explicit choice, including "none" | Not chosen |
| Key rings | None | Outbox, rate-limit identifier, and email code in `OTP` mode | Missing, wrong size, shared between purposes, not exactly one active |
| Outbox worker | [SP-008](../technical-spikes/SP-008.md#proposed-rules) | 1 to 50 parallel, 1 to 100 attempts, timeout 1 to 60 s, lease at least twice the timeout and at most 10 min, backoff at most 24 h, poll 0.1 to 60 s | |

A value outside its range stops the startup. Only the registration limit may be weaker than SEC-001, because many users can share one address. The other two per-IP limits are new. IPv6 addresses count per /64 network.

A default role retired at runtime lets activation continue, but the next restart fails. This is intended, so that the mistake is noticed.

**Replicas.** All processes need the same policy and keys.

| Option | Consequence |
|---|---|
| **Expose a fingerprint (recommended)** | Policy values and key IDs are hashed, never key material. The Host compares replicas in its health checks. Rolling changes still work. Different keys under the same ID stay unnoticed here. They cause decryption errors, or for HMAC keys wrong codes and separate limits per replica |
| Store it in the database and refuse a mismatch | Strict, but blocks every rolling change |
| Documentation only | A mismatch goes unnoticed |

**Implementation note (M2.2):** problems are reported in two steps, first all of the configuration, then all of the adapters, because adapters are built from the checked configuration.

**Accepted when** a startup test covers every refusal in the table, changing the input object later has no effect, and two different policies give different fingerprints.

## A4. Start of the remediation period
**Context.** Critical 7, High 30 and Medium 90 days are decided, the start is not (ASVS V15.1.1).

| Option | Consequence |
|---|---|
| Publication of the advisory | Strictest. Time can pass before we could know |
| **The earliest of: a maintainer receives a report, a scan shows it, we get a notice (recommended)** | Needs a daily scan, and the date of receipt must be recorded, also for private reports |
| Availability of a fix | Easy to meet, but a Critical finding without a fix would have no deadline |

Recommended details: the period ends with the fix on `main`, and after the first release with a published version. Without an upstream fix, the same deadline applies to a mitigation or an accepted exception with an end date. An exception does not replace release gate R3: no unresolved High or Critical. Severity is the higher of the advisory and our own assessment. `pnpm audit` does not see the Prisma engine binary, so its release notes need a separate check.

**Accepted when** the release policy says this and a scheduled daily audit runs in CI.

## A5. Schema
**Context.** The [SP-002 SQL](../../spikes/sp-002/identity/prisma/migrations/20270101000000_identity_init/migration.sql) is the starting point. M2 creates only what it uses. Later milestones add their tables, columns and values.

**Tables:** `accounts`, `account_email_claims`, `password_credentials`, `security_action_tokens`, `roles`, `permissions`, `account_roles`, `role_permissions`, `authorization_gate`, `rate_limit_buckets`, `security_events`, `outbox_messages`, and one new table.

| Change to the candidate | Reason |
|---|---|
| `account_email_claims`: only `CURRENT`, no change request. A claim is either verified or has an expiry, never both or neither | Email change is M5. The candidate allows an unverified claim that never expires |
| `security_action_tokens`: only the purpose `EMAIL_VERIFICATION`, no change request | M4 and M5 add theirs |
| New table `rate_limit_attempts`: scope, identifier digest, recent times, expiry | A bucket with one count can store neither the sliding window nor the time of the last email. One statement checks and adds a time. The hourly email limit uses it too and so becomes sliding, which is stricter than the fixed window of SEC-001 |
| `outbox_messages`: `CANCELLED`, payload removed in every final state, fixed error codes | [SP-008](../technical-spikes/SP-008.md#findings), needs Checkpoint B |
| `accounts`: new `activated_at` | Separates a registration that was never completed from a deleted account, whose tombstone must stay. A CHECK keeps it empty while pending and requires it when active or suspended |
| `roles`: new mark for default roles | A2. Only the deployment script may write it. Runtime gets no right to this column, in M6 either |
| `outbox_messages`: a type for messages the worker discards | A7, number 2. They hold an encrypted filler of similar size instead of an address and proof, and expire after 24 h. They end as `DELIVERED`, but the worker reports them under their own code |
| `authorization_gate` is included | The deployment script that creates roles must take it |

**Rights.** Less than in SP-002, because M2 has no role administration.

| Role | Rights |
|---|---|
| Runtime: read | The M2 tables except `authorization_gate`. Not the migration history |
| Runtime: insert and update | `accounts`, `security_action_tokens`, `rate_limit_buckets`, `rate_limit_attempts`, `outbox_messages` |
| Runtime: insert, update and delete | `account_email_claims`, `password_credentials` |
| Runtime: insert only | `account_roles`, `security_events` |
| Maintenance: delete | Proofs 24 h after expiry, messages 7 days after the end, old limit rows, accounts without `activated_at` after the pending lifetime, security events after 90 days. Cannot read hashes, digests or payloads |
| Product | None |

M6 adds the rights for role administration.

**Reclaiming an expired registration** needs no delete right: runtime marks the old account `DELETED`, removes its claim and credential, invalidates its open proof, cancels its message, and creates a new account in the same transaction.

| Option | Consequence |
|---|---|
| **Only the M2 tables (recommended)** | Later migrations extend `account_email_claims` and `security_action_tokens` |
| All 23 candidate tables now | Freezes tables that no code has used |

**Accepted when** the migration matches this list, clean and repeated deploys pass, the catalog fingerprint is checked in CI, and rights tests cover runtime, maintenance and product. DATA_MODEL and ADR 0008 then name 23 tables plus the gate.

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
| `CONFIRM_EXISTING_CREDENTIAL` | `proofToken`, or `email` and `code` | `password` |
| `RESTART_REGISTRATION` | `proofToken`, or `email` and `code` | `newPassword` |

`verificationAction` becomes required. A proof of the mode the deployment does not use is refused. Raw password limit: 2048, as decided in M1.

| Situation | Answer |
|---|---|
| Malformed input, or new password too short, too long or blocked | 400 `VALIDATION_FAILED` |
| Proof wrong, expired, used, replaced, or too many attempts | 400 `INVALID_CHALLENGE`, always identical |
| Proof valid, original password wrong | 400 `AUTHENTICATION_FAILED`, so the page can offer a restart. Only someone with the proof can see this. Counts as an attempt; after the fifth the proof is used up and a new email is needed |
| Body too large, wrong content type | 413, 415, both `VALIDATION_FAILED`. New in the OpenAPI file and the error catalog, which maps this code only to 400 |
| IP limit reached | 429 |
| Recipient limit reached | Same 202 or 400 as otherwise, because 429 would show that the address is in use |
| Hash queue full, database or key missing, A1 | 503 |

**Order of checks at confirmation.** First the rules that depend on nothing but the input, then the proof, and only then the rule that compares the new password with the email address. Otherwise the error would show whether the address has a pending registration. A password refused by that last rule uses up neither the proof nor an attempt. An attempt is reserved in the database before any password is hashed, so parallel requests cannot exceed the limit, and it is given back when the failure is ours (503). A crash in between costs the user one attempt.

**Email codes.** Six digits do not say which registration they belong to. The draft uses a `challengeToken` for that, but no answer to register or resend delivers one, and the candidate schema does not store one. Only the draft's login answer has a challenge of type `EMAIL_VERIFICATION` with a token. M3 must align it with the choice made here. A refused resend must also look like a successful one while the earlier code keeps working.

| Option | Consequence |
|---|---|
| **Send the address with the code, without a token (recommended)** | The client already knows it. Nothing to store, rotate or return, and the 202 body is the same in both modes. Replaces `challengeToken` in this request only. EMAIL-002 allows an "indistinguishable public flow" |
| New random token for each email, returned by register and resend | After a refused resend the client holds a token that cannot work, and we may not tell it. Needs a new column |
| Token only by email | The mail then contains a link and a code, and the code adds nothing |
| Leave EMAIL-002 out of M2 | Less work, but changes the approved scope |

The stored HMAC of a code is bound to the ID of its own proof, so a code never works for another one.

**Risks of `OTP` mode that no option removes.** They come from the six digits and the approved limits. `LINK` has neither, so it stays the default.
- **Blocking:** a stranger who knows the address can use up the attempts and the emails, so the owner cannot finish registering while this goes on.
- **Guessing:** five codes an hour with five attempts each allow 25 guesses an hour. That is a chance of about 0.06% a day, or 20% in a year of constant attack on one address, to activate an account for a mailbox the attacker does not own. The owner would receive up to 120 emails a day. An attacker who accepts any address can spread the guesses: one IP reaches about 400 an hour, a chance of about 1% a day, and more with more IPs. A Host that treats a verified address as proof of identity should use `LINK`. A daily limit would lower the chance but make blocking easier. We do not propose one.

**Accepted when** contract tests compare real responses with the OpenAPI file for every row, and the responses for new, pending, active, suspended and unknown addresses are identical in status, headers and shape. For codes: a resend at 59 seconds, a sixth email and a resend by a stranger all leave the earlier working code usable or replace it with one that was sent. A wrong code with a password containing the address gives the same answer for real and unknown addresses. An address whose registration expired can register again in both modes before any cleanup has run.

## A7. Behaviour to settle
Items 1, 2, 4 and 5 are open in the specifications. **Item 3 changes the wording of M1 decision 18.**

| # | Question | Recommendation | Alternative |
|---|---|---|---|
| 1 | Someone registers an address that is already pending | Keep the first password and treat it as a resend. The mailbox owner can always restart | Replace the password: whoever registers last wins |
| 2 | Register or resend for an active or suspended address | Send a notice without a proof, the same for both. The owner learns of it, and the paths do similar work. On resend, an unknown address gets no email. Instead a message is queued that the worker discards, so the API does the same work. These messages count under a separate limit with the same work, so a stranger cannot use up the emails of an address before its owner registers. An expired registration counts as unknown. If a registration commits between the limit and the resend, the resend still queues only the discarded message: no email goes out that the real limit did not count. Notices expire after 24 h | Send nothing: simpler, but easier to measure and confusing for a real user |
| 3 | Decision 18 and SEC-001 count 60 seconds "from the last send". The worker sends later than the API answers. What is "send"? | The moment the API accepts the request. The limit commits first, in its own transaction as SP-003 requires, so a failure right after it costs the user one email of the budget. A refused resend keeps the previous proof valid. If the worker was delayed, two emails can arrive less than 60 seconds apart. SEC-001 then says "from the last accepted request" | The real delivery: matches the wording, but the answer depends on the worker, and during an outage no limit would apply |
| 4 | Limits for resend and confirm are missing in SEC-001 | Resend 10 per 15 min and confirm 30 per min, per IP. Confirm also starts a password hash | No limit: lets anyone fill the hash queue |
| 5 | What does "block product words and the email" mean for 15 characters or more? | Ignoring case, remove every product word, the address, and its local part if it has 4 characters or more. Refuse if fewer than 8 characters remain | Exact match: almost never applies. Any occurrence: refuses good long passphrases |
| 6 | **Added and accepted after the M2.2 review, 2027-01-01.** A registration finds the email limit used up and no live account | Create the pending account without an email. A later resend sends one | Create nothing: the answer is still 202, but every resend does nothing either |

**Known limits.** A stranger who knows an address can trigger up to five emails an hour and replace the link each time. After the fifth, the last link stays valid. Notices use the same limit, so M4 must decide whether password reset gets its own. The rule in 5 does not judge the remaining characters.

**Accepted when** each row has a test for the chosen behaviour, including five resends for an unknown address followed by a registration that still sends its email, a resend for an expired registration, and a resend at the same moment as a registration.

## A8. Data classification
For ASVS V14.1.1. Later milestones add their data.

| Class | Data in M2 | Protection | Kept |
|---|---|---|---|
| Secret, never stored | Password | Memory only. Never in logs, errors, events or URLs | Request |
| Secret, stored protected | Password hash | Argon2id. Never leaves persistence except to verify | Until replaced or deleted |
| | Proof and code digests | SHA-256, or HMAC for codes | 24 h after expiry |
| | Link proof, email code and address inside the email payload | AES-256-GCM, bound to the message. API and worker can both decrypt it. Elsewhere never in logs or events, and in a URL only as fragment | Until sent, replaced or expired |
| | Encryption and HMAC keys, database and SMTP credentials | Host secret store, never in the identity tables | Rotation rules of SP-005 |
| Personal | Email address, original and normalized | Identity schema only. Never in logs or event metadata | Until deletion. If never verified: 24 h, and up to 24 h more in the expired proof |
| | IP address and email as limit identifiers, also for unknown addresses | HMAC only | Until the window ends |
| Internal | Account ID, status, roles, permission codes, configuration, security events | Role rights. No personal data in event metadata | Events 90 days |
| Public | OpenAPI file, source code | None | |

**Accepted when** the maintainer has reviewed the table and a test searches database rows, logs and responses for the secrets of a full registration.

## A9. Decisions after the first M2 report
**Decided by the maintainer on 2027-01-02.**

| Question | Decision |
|---|---|
| Answer times showed whether an address is registered ([measurement](M2-REPORT.md#timing)) | Every answer that depends on an address takes a minimum time. New setting `limits.minimumAnswerMs`: default 500, allowed 100 to 2000, so it cannot be switched off |
| A3 refuses a start without mail settings. Only the worker sends mail | The worker refuses, the API starts. This replaces "Startup refuses: Missing" of A3 for the API |

The time starts after the limit per client. Malformed input and a 429 for the client are answered at once, because they do not depend on the address.

**Accepted when** tests show that every such answer waits, also a failure, and the measurement shows no difference between the kinds of addresses.
