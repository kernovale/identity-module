# M3 Checkpoint A: Decisions
**Status: accepted by the maintainer on 2027-01-02, without changes:** A1 to A9, C1 to C6, and the two dependencies. Production code waits for Checkpoint B. Scope, phases and requirements are in the [plan](M3-PLAN.md).

"Accepted when" lists the tests that must pass later. The text below is the accepted proposal; the specifications now contain the rules.

| # | Question | Recommendation |
|---|---|---|
| [A1](#a1-familiar-devices) | How do we recognise a familiar device? | A random secret, issued only after a completed login, valid for one account |
| [A2](#a2-login-results-and-challenges) | What does login answer when more is needed? | Generic failure. No challenge can be issued before M4. Hosts must choose `mfa.mode`, and M3 accepts only `DISABLED` |
| [A3](#a3-password-failures-and-lockout) | How are failures counted? | The last failure times in one row per counter, decided under the account lock |
| [A4](#a4-sessions-and-refresh-tokens) | Accept the session tables? | Yes, five new tables. Reuse is judged before any refresh limit |
| [A5](#a5-access-tokens-and-keys) | How are tokens signed and keys configured? | `jose`, one P-256 key ring, database clock, signing before the commit |
| [A6](#a6-activity-and-revocation) | Who extends and ends sessions? | The Host marks activity. Revoking other sessions and logout-all get no route before M4 |
| [A7](#a7-transport-and-http) | Accept the HTTP contract? | Yes, one profile per mount, Host port for the BFF, module checks `Origin` itself |
| [A8](#a8-limits-hashing-and-timing) | Is the minimum answer time enough? | No. Also give the database work before and after the hash a fixed time, for registration too |
| [A9](#a9-migration-retention-and-events) | How are refusals logged without flooding? | Counted per minute, written at most once a second per process |

## Conflicts in approved documents
These need a decision, because the documents disagree or a rule cannot be met in M3.

| # | Conflict | Proposal |
|---|---|---|
| C1 | AUTH-002 and AUTH-003 want a restricted `EMAIL_VERIFICATION` challenge when somebody logs in to an unverified account. AUTH-001 forbids showing whether an address is registered. **Both cannot hold**, see [A2](#a2-login-results-and-challenges) | Generic failure. Remove `EMAIL_VERIFICATION` from the login challenges |
| C2 | The [M1 gate](../technical-spikes/M1-REPORT.md#work-that-follows-from-the-decisions) "Parallel sessions" requires in M3 that a user can revoke every own session. REAUTH-002 requires a grant for that, which M4 builds | Split the gate: list and current logout in M3, revoking others in M4 |
| C3 | The draft gives logout no 401 and no 403. The accepted CSRF rule needs 403. Without 401, a logout that ended nothing would look successful | Add both, see [A7](#a7-transport-and-http) |
| C4 | SES-003: after an uncertain refresh, do not retry, sign in again. Error catalog: 503 is transient, do not log out | The 503 of a refresh says whether a retry is safe, see [A7](#a7-transport-and-http) |
| C5 | SEC-001 limits refreshes to 10 a minute per session. SES-003 requires that any reused token ends the family. A thief could use up the limit so that the victim's reused token gets 429 and is never noticed | Reuse in a live session is judged before any limit, see [A4](#a4-sessions-and-refresh-tokens) |
| C6 | SEC-006 answers a missing dependency with 503. An administrator without MFA has no transient problem, and 503 would confirm the password | Generic failure and an operational event, see [A2](#a2-login-results-and-challenges) |

## A1. Familiar devices
**Context.** PWD-002: a stranger must not be able to lock a user out of a device that the user already uses. IP address, `User-Agent` and a device ID from the client prove nothing.

**Design.** A device secret of 256 random bits. The database holds only its SHA-256 digest, together with the account.

| Topic | Recommendation |
|---|---|
| Issued | Only in the transaction that completes a login. From M4 that includes MFA when required. Registration, activation and failed logins never issue one |
| What it does | Selects the failure counter. It never logs in, never replaces MFA and never lifts a limit |
| Unknown, expired, or of another account | Ignored without a sign. The general counter applies |
| Browser | Cookie `__Host-identity_device`: `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`. Same for `WEB_BFF`, because it gives no access |
| Native | Field `deviceToken` in login and its answer, kept in the secure storage of the system |
| Lifetime | 90 days after the last completed login. A completed login replaces a secret older than 180 days, so none lives longer than 270 days. If the answer with the new secret is lost, the device is unfamiliar until its next completed login |
| Number | The 20 last used per account, others are removed ([B1](M3-CHECKPOINT-B.md#decisions); this page first said "newest"). The column `last_used_at` orders them. The maintainer accepted it on 2027-01-02, because the expiry no longer shows the order once a Host changes the lifetime |
| Logout | The device stays familiar. That is its purpose. **M3 offers no way to withdraw a shared or lost device**; it ends by expiry. From M4, a password change, reset or logout-all does it |
| Security version changes | All devices become unfamiliar, because each stores the version. One exception for M4: a password reset or change done **on** a familiar device keeps that one |
| Failure counter | Its own row ([A3](#a3-password-failures-and-lockout)), deleted together with the device |

```mermaid
flowchart TD
  L[Login with email, password and perhaps a device secret] --> Q{Secret known, unexpired,<br/>same account and version?}
  Q -->|Yes| D[Counter of this device]
  Q -->|No| G[General counter of the account]
  D --> V{Counter locked?}
  G --> V
  V -->|Yes| F[Generic failure, lock unchanged]
  V -->|No, wrong password| C[Count here only, generic failure]
  V -->|No, right password| S[Complete login, clear this counter only,<br/>issue or renew the secret]
```

**Why the exception for M4.** During a steady attack the general counter is locked most of the time. If a reset made every device unfamiliar, the reset itself would lock the owner out.

| Alternative | Why not |
|---|---|
| Signed token without a table | Cannot be revoked one by one, and adds a key purpose |
| New secret at every login | A lost answer or two logins at once make the device unfamiliar. It detects no theft, because nobody compares |
| One secret for all accounts in a browser | Links accounts, and a planted cookie could be registered for a victim |

**Limits that remain.** Somebody without a familiar device can still be locked out for up to 15 minutes at a time. One browser remembers one account; the last login wins. Whoever steals a secret gets five more guesses per window. The cookie identifies a browser for months, so the Host must name it in its privacy notice.

**Accepted when** failures elsewhere never lock a familiar device and its failures never lock others; a secret of another account, an old version or after expiry counts as unknown; two accounts cannot share a counter; the secret appears in no row, log, event or browser-readable place.

## A2. Login results and challenges
**Context.** M3 has no TOTP (M4) and no Google (M5), so no second step can be completed.

| Account | Right password | Counted? |
|---|---|---|
| Active, nothing else required | `AUTHENTICATED` | Clears the counter used |
| Pending, suspended, deleted, unknown | Generic failure | No |
| Administrator: holds a role with an `identity.*` permission | Generic failure, operational event `MFA_UNAVAILABLE` | No |
| Active, wrong password | Generic failure | Yes |
| Any other state, wrong password | Generic failure | No. A guess reveals nothing there, and a stranger could otherwise raise the lock level before the owner's first login |

"Generic failure" is always the same 400 `AUTHENTICATION_FAILED`.

**C1, the unverified account.** A special answer would let anyone test an address:
1. Register `victim@example.com` with a password of your own. The answer is always 202.
2. Log in with that password.
3. If login says "verify your email", the address was free. If it fails, somebody already has it, because a second registration keeps the first password (M2 decision A7).

So the answer must be the same. The cost: a user who forgot to verify sees only "login failed". The sign-in page should always offer "resend the verification email". The restricted proof that AUTH-002 asks for is the one from M2.

| Alternative for C1 | Consequence |
|---|---|
| Challenge as specified | Opens the test above |
| Email the owner at a login to an unverified account | Costs the email budget, which a stranger could use up |

**MFA mode.** Hosts must set `mfa.mode`. M3 accepts only `DISABLED` and refuses to start with `OPTIONAL` or `REQUIRED`, problem `NOT_AVAILABLE`. M4 opens them. This way no deployment believes it has MFA. Without the setting, adding it in M4 would break every Host.

**What exists in M3**

| Part | M3 | Later |
|---|---|---|
| Result type with `AUTHENTICATED` and `CHALLENGE_REQUIRED` | Yes, in TypeScript and OpenAPI. M3 never returns the second | M4 |
| One function that completes a login. It asks a policy for missing steps and refuses if there is any | Yes | M4 adds steps, not ways around it |
| Guard refuses everything that is not a valid access token, so also every future challenge token | Yes | |
| Table, issue, attempts, single use, expiry of challenges | No | M4 with SP-007; account linking M5 |

| Alternative | Why not |
|---|---|
| Create the challenge table now | Freezes columns that no code uses. M2 decision A5 rejected the same |
| Return a challenge that cannot be completed | Presents a missing feature as available |
| Let administrators in without MFA until M4 | Forbidden by ADMIN-001 |

Supported tools cannot create an administrator before M6, so that row only matters after a manual database change. A session that exists **before** an account becomes administrator has no MFA evidence. M6 must check the evidence on every administration route.

**Accepted when** all refusals are identical in status, headers and shape; the sequence register, login gives the same answer for a free and a taken address; an account with an `identity.*` role gets no session; a start without `mfa.mode`, or with another mode, fails.

## A3. Password failures and lockout
**Model.** One row per counter in `authentication_lockouts`: general (no device) or one device. It holds up to four recent failure times, a level from 0 to 5 and `locked_until`.

```mermaid
sequenceDiagram
  participant C as Client
  participant I as Core
  participant DB as PostgreSQL
  participant K as Hash queue
  C->>I: Login
  I->>DB: Limit per IP (own transaction)
  I->>DB: Read account, hash, credential revision (no lock)
  I->>K: One Argon2id check, against a fixed dummy hash if there is no password
  I->>DB: Lock account. Read clock, state, revision, counter again
  alt Account not active, or revision or version changed
    I-->>C: Generic failure, nothing counted
  else Counter locked
    I-->>C: Generic failure, lock unchanged, even with the right password
  else Wrong password
    I->>DB: Count, perhaps lock, event. Commit
    I-->>C: Generic failure
  else Right password and nothing missing
    I->>DB: Clear counter, device, session, refresh token, event. Commit
    I-->>C: Credentials
  end
```

**Rules**
1. A failure counts for 15 minutes: times later than `now - 15 minutes` are kept. All times come from the database after the lock.
2. The fifth failure in the window locks for 1, 2, 4, 8, then always 15 minutes, and empties the list. **After a lock ends, five new failures are needed for the next one.**
3. The level stays until a completed login clears it, or a password reset in M4. It does not fall with time (M1 decision 17).
4. Parallel guesses do not help: results are judged one after another under the lock. After the fifth failure the rest are refused, even a correct one.
5. A full hash queue or an outage counts nothing.
6. A hash with outdated parameters is replaced **only after the login has committed**, if it is still the same hash, without a new revision or security version. Earlier, the second hash would reveal a right password on a locked account. If it fails, the login still succeeds.

Rule 2 is an interpretation, because "five in any 15 minutes" does not say what happens after a lock:

| Option | Consequence |
|---|---|
| **Empty the list at the lock (recommended)** | As tested in SP-003. At the highest level at most 5 guesses in 15 minutes, about 480 a day for each counter |
| Keep the times | Right after a 1-minute lock, one typing mistake locks again for 2 minutes, then 4, 8 and 15 |

| Alternative for the model | Why not |
|---|---|
| One row per failure | Needs cleanup and counting, for at most four values |
| Counters on the device row | Two places for one algorithm, and M4 adds MFA counters |
| Limit tables of SEC-001 | Keyed by a pseudonym that a key rotation resets, and they commit separately from the login |

**Accepted when** tests cover 14:59 and 15:00 minutes, each level, the cap, blocked attempts, 20 simultaneous failures, a correct password among them, a late failure and a late success after a password change, and each reset rule. A locked account with an outdated hash and the right password causes exactly one hash. Removing the lock or reading the clock too early must make tests fail.

## A4. Sessions and refresh tokens
**Tables.** The exact proposal, with all columns, checks and indexes, is [`m3-candidate.sql`](../../spikes/sp-003/sql/m3-candidate.sql). It started from the [SP-002 candidate](../../spikes/sp-002/identity/prisma/migrations/20270101000000_identity_init/migration.sql). The diagram shows the main fields.

```mermaid
erDiagram
    accounts ||--o{ sessions : has
    sessions ||--|{ refresh_tokens : "one family"
    refresh_tokens o|--o| refresh_tokens : "successor, same session"
    accounts ||--o{ familiar_devices : trusts
    accounts ||--o{ authentication_lockouts : counts
    familiar_devices o|--o| authentication_lockouts : "own counter"
    sessions {
      uuid session_id PK
      uuid account_id FK
      int security_version
      text primary_method "PASSWORD"
      text device_name "optional, display only"
      timestamptz created_at
      timestamptz last_activity_at
      int idle_timeout_seconds
      timestamptz idle_expires_at
      timestamptz absolute_expires_at
      timestamptz revoked_at
      text revoked_reason
    }
    refresh_tokens {
      uuid refresh_token_id PK
      uuid session_id FK
      bytea token_digest UK
      uuid previous_token_id UK
      timestamptz issued_at
      timestamptz consumed_at
    }
    familiar_devices {
      uuid device_id PK
      uuid account_id FK
      bytea token_digest UK
      int security_version
      timestamptz created_at
      timestamptz last_used_at
      timestamptz expires_at
    }
    authentication_lockouts {
      uuid lockout_id PK
      uuid account_id FK
      text category "PASSWORD"
      uuid device_id "empty: general"
      timestamptz_array recent_failures
      int lock_level
      timestamptz locked_until
    }
    rejection_counts {
      text event_type PK
      text scope PK
      timestamptz minute PK
      bigint count
    }
```

| Change to the candidate | Reason |
|---|---|
| No MFA columns, no `GOOGLE` | M4 and M5 add them. An old session then has no MFA evidence, which is the safe value |
| No `revoked_at` on refresh tokens | The session decides alone. Two flags could disagree |
| Checks for times, reasons and name length | The database refuses impossible states |
| `device_id` in lockouts, unique also when empty | One general counter per account. A counter cannot name a device of another account |
| Two tables are new: `familiar_devices` and `rejection_counts` | The data model and ADR 0008 then name 25 tables plus the gate |
| Runtime may delete only `familiar_devices` | Sessions and tokens are evidence of reuse |

**Lock order.** Account, then devices and counters, credential, session, refresh token. Every login, refresh, logout and revocation takes the account lock first. Later security changes use the same shared function: raise the version, revoke all sessions, in one transaction. M4 and M5 call it; M3 tests it without a route.

**Refresh**
```mermaid
flowchart TD
  T[Refresh token] --> L{Look up digest, no lock}
  L -->|Used, session still live| F{Over 10 failed reuse<br/>commits this minute?}
  F -->|Yes| Y
  F -->|No| R
  L -->|Unknown, or session ended| A{Limit per IP}
  L -->|Current| B{Limits per IP and session}
  A -->|Exceeded| Y[429]
  A -->|Free| X[401 SESSION_INVALID]
  B -->|Exceeded| Y
  B -->|Free| R[Lock account, read clock and everything again]
  R --> S{Account active, version equal,<br/>not revoked, both deadlines ahead?}
  S -->|No| X
  S -->|Yes| U{Token already used?}
  U -->|Yes| V[Revoke session, event, notice. Commit] --> X
  U -->|No| N[Use it up, store successor, sign. Commit] --> O[New credentials]
```

- **C5:** a used token of a live session passes no limit, so nobody can hide a reuse by exhausting one. The first one committed ends the session. Used tokens sent at the same moment wait for the account lock once, then find the session ended.
- **If that reuse cannot be committed** (next point but one), the session stays alive and the request could be repeated without end. Only such failed attempts are therefore counted, 10 per minute and session; then 429, before the account lock is taken. Logout shares this count and then answers 503 without the lock. This hides nothing, because the failure was already reported. It can delay the detection by up to a minute after the key is back.
- Tokens of an ended session take no account lock, so an old token cannot be used to block an account.
- Reuse, event and notice commit together, as SES-003 requires. If the notice cannot be encrypted, nothing commits, the answer is 503, and the next use of the old token is detected again. **Until then the thief's session stays alive.** SES-003 and SEC-005 require one commit for all three, so changing this needs a decision. The start already refuses without that key.
- The notice does not use the email limit of the address. Otherwise a stranger could use it up and suppress the warning. There is at most one per session.
- The answer for reuse is the same as for any invalid token.

**Clock steps.** After a failover the database clock can be slightly behind a stored time. Deadlines are judged by the clock alone, but a time that is written never precedes the stored one it follows. Otherwise a check would refuse the row and the answer would be 500.

**Retention.** The maintenance job deletes a session with its tokens 30 days after `idle_expires_at`. A session revoked early is therefore kept up to 60 minutes longer than 30 days, the longest idle timeout. A session that still works is never touched.

**Checked for this document** with [`check-m3-candidate.ts`](../../spikes/sp-003/scripts/check-m3-candidate.ts). `m3-candidate.sql` was applied to a database with the M2 schema and 1,000 accounts, on PostgreSQL 18.7. It refused a second current token, a second root, a predecessor of another session, two successors, a second general counter and a counter for a foreign device. Deleting a session removed its whole chain. Every foreign key has a full index; without one, the reviewer measured 27 ms for each deleted account with a million sessions, which would stop the registration cleanup of M2 by its timeout. This is no replacement for the spike: one machine, one run for each constraint, no roles, no load.

**Accepted when** SP-003 passes with these tables, including 20 used tokens at once, a notice that cannot be encrypted, and a database clock that steps back; a populated M2 database migrates without changed rows, and rights tests cover all roles.

## A5. Access tokens and keys
| Topic | Recommendation |
|---|---|
| Library | `jose` 6.3.1 (MIT, no dependencies), a **new runtime dependency** of `identity-node`. SP-005 used it. Writing JWT handling ourselves is riskier |
| Port in Core | `AccessTokens.issue` and `.verify`. Core knows no JWT, key or algorithm |
| Key ring | `keys.accessToken`: `id`, `state`, private key for `ACTIVE`, public key for `VERIFICATION_ONLY`, a check value, and `usableUntil`, which every `VERIFICATION_ONLY` key needs |
| Startup refuses | Anything but P-256, zero or two active keys, a key pair that does not match, duplicate IDs or material, also shared with another purpose, overlap without an end |
| Issuer, audience | New settings `accessTokens.issuer` (HTTPS URL without query or fragment) and `accessTokens.audience`. No default, part of the fingerprint. Every product and environment needs its own |
| Clock | The database judges `iat`, `exp` and `usableUntil` as well as the session, with the 5 seconds tolerance of SP-005. The session deadlines have no tolerance |
| Order | Sign inside the transaction as the last step, then commit, then release. Signing is local and short. If it fails, nothing commits |
| Rotation | Distribute, switch, overlap, retire, as in SP-005. Overlap: access lifetime + idle timeout + 5 seconds + rollout time. The maintainer added the idle timeout on 2027-01-02, so that a client that was idle is told to refresh and not to sign in |

**Consequence for key managers.** A KMS that signs over the network is not supported, because no network call may run inside a transaction. Keys from a secret manager work.

| Alternative | Why not |
|---|---|
| Sign after the commit | A failure leaves a session that nobody can use but that appears in the list |
| Clock of the API server | A clock that is wrong by more than 5 seconds refuses valid tokens. INF-002 already prefers the database |

**Lifetimes**, copied into the session at login:

| Setting | Default | Allowed |
|---|---|---|
| Access token | 5 min | 1 to 10 min |
| Idle | 30 min | 5 to 60 min |
| Absolute | 24 h | 1 to 24 h |
| Familiar device | 90 days | 1 to 90 days |

**Accepted when** the SP-005 tests pass with ES256, RS256 and a wrong curve are refused, a token of another deployment is refused, and a failing key gives 503 and never 401.

## A6. Activity and revocation
**Every protected request** checks the signature and then reads account and session in one query on the primary: active, same version, not revoked, both deadlines ahead. The query also refuses a read-only replica with 503, because a replica can lag behind a revocation.

**Activity.** Core offers `sessions.recordActivity(principal)`. In NestJS, `@MeaningfulActivity()` on a product route calls it after the handler succeeded. No identity route has it, so refresh, lists and polling never extend anything. If recording fails, the product answer stays and `observe` reports it.

It extends to `now + idle timeout`, never beyond the absolute deadline, and writes at most once a minute per session. A session can therefore end up to one minute early, never late.

**A trap found while preparing this.** A single conditional `UPDATE` looked sufficient. It **revived an expired session** when the row was only locked, not changed, while the statement waited: PostgreSQL then does not check the condition again. Locking the session row first and deciding in a second statement refused this case in three of three runs. The independent reviewer saw the same. So activity locks the session row, never the account, and then decides. SP-003 gets a permanent test.

| Operation | M3 | Reason |
|---|---|---|
| Show current session, list own sessions | Route | Only live sessions. Newest first, 20 by default, at most 100, opaque cursor |
| Logout of the current session | Route, no grant | SES-004 |
| Revoke another own session, logout all | **No route, 404.** Internal functions with tests, not on the public facade | Needs a grant from M4 |
| Suspend, password change | Shared function only | M4 to M6 |

| Alternative | Why not |
|---|---|
| Serve them and always answer `REAUTHENTICATION_REQUIRED` | Sends the client to a step that does not exist |
| Export the functions for Hosts | A Host could offer them without a grant |

**Logout**

| Presented | Result |
|---|---|
| Valid access token, or the current refresh token even if the access token has expired | 204, session revoked. If both are presented and belong to two sessions, both end |
| Used refresh token of a live session | 204, handled as reuse |
| Unknown refresh token, or any credential of an ended session | 204 |
| Nothing, in a browser | 204 |
| Only an expired access token | 401 `ACCESS_TOKEN_EXPIRED`. Nothing ended, so 204 would mislead |
| Only an invalid access token, or nothing outside a browser | 401 `SESSION_INVALID` |

A browser cookie is cleared with every 204. Each session ends in its own transaction, so two accounts are never locked together. An unknown token or an ended session takes no lock.

Logout has no rate limit. For a live session, a refusal would leave it alive. For an unknown token a limit would save nothing: counting costs a write, the lookup is one read by index.

**Login over an existing session.** After a completed login in a browser, the module ends the session whose cookie came with the request, reason `REPLACED`, as ASVS V7.2.4 asks. Otherwise it would stay alive where nobody can reach it. Native clients log out first.
- It runs after the login committed, in its own transaction, because the other session can belong to another account. If it fails, `observe` raises an alert. The old session then ends by its idle timeout, or, if a thief keeps it active, at its absolute deadline at the latest.
- In `WEB_BFF`, `BffSessions` supplies the old session, and it ends only after the Host stored the new one.
- If the cookie holds a **used** token of a live session, SES-003 applies: reason `REFRESH_REUSE`, event and notice. The login still succeeds. This also happens after a lost refresh answer (C4), so that user gets a warning without a theft. The server cannot tell the two apart, and staying silent would hide a real theft.

**Number of sessions.** No limit, documented in the README (ASVS V7.1.2).

**Accepted when** tests cover each boundary one millisecond before and at the deadline, activity against logout and version change, each row of the logout table, a second login in one browser with a current and a used token, no extension by any identity route, another user's session never visible, and that both privileged routes answer 404.

## A7. Transport and HTTP
**Profile.** Each mount of the module has exactly one profile, set in the code of the Host. A product with a web and a native client mounts it twice under two paths. No request can choose.

```mermaid
flowchart LR
  subgraph B[Browser]
    S[Scripts]
    J[HttpOnly cookies]
  end
  N[Native app]
  subgraph H[Host process]
    M1[Mount WEB_BFF] --> P[BffSessions port,<br/>implemented by the Host]
    M2[Mount BROWSER_COOKIE]
    M3[Mount NATIVE_TOKEN]
    C[Core]
  end
  J -->|Host session cookie| M1
  S -->|access token from memory| M2
  J -->|refresh cookie| M2
  N -->|tokens in body and header| M3
  M1 --> C
  M2 --> C
  M3 --> C
```

| | `WEB_BFF` | `BROWSER_COOKIE` | `NATIVE_TOKEN` |
|---|---|---|---|
| Login answer | `{ transport }` only | Access token | Access, refresh and device token |
| Refresh token | Host, server side | Cookie `__Host-identity_refresh` | Body |
| Protected requests | Cookie of the Host | `Authorization: Bearer` | `Authorization: Bearer` |
| `POST /sessions/refresh` | 404. The Host refreshes through TypeScript | Cookie | Body |
| CSRF check | All changes that use or set a cookie, also product routes behind our guard | Login, refresh, logout | None. Requests with `Origin` are refused |
| Cookies read | Host session, device | Refresh, device | None |

**BFF responsibilities.** The module verifies, rotates and revokes. The Host implements `BffSessions`: store the credentials, set and read `__Host-identity_bff`, find the access token of a request, end the session, and refresh one at a time. If storing fails after a login, the module revokes the new session, reason `NOT_DELIVERED`, and answers 503. A BFF on another server uses `NATIVE_TOKEN` over the internal network and must be listed in `trustedProxies`.

**Cookies.** `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`, no `Domain`. The refresh cookie ends with the absolute deadline. There is no switch to weaken them. Page and API must share one site, such as `app.example.com` and `api.example.com`; other combinations need the BFF.

**CSRF.** `POST`, `PUT`, `PATCH` and `DELETE` need an exactly listed `Origin` and `X-Identity-CSRF: 1`, otherwise 403 `CSRF_REJECTED`. `allowedOrigins` is required for both browser profiles: HTTPS, or HTTP on localhost. The module checks `Origin` itself, so a wrong CORS setup of the Host does not open it. CORS stays with the Host, as in M2.

**Guards.** `@Authenticated()` joins `@Public()`. A route with neither stays refused. `@RequirePermissions` does not exist before M6. The principal is an object that only Core can create; Core refuses a copy made from request data.

**Operations and answers**

| Operation | Success | Refusals besides 500 and 503 |
|---|---|---|
| `POST /auth/login` | 200 | 400 `VALIDATION_FAILED` or `AUTHENTICATION_FAILED`, 403 `CSRF_REJECTED`, 413, 415, 429 |
| `POST /sessions/refresh` | 200 | 400, 401 `SESSION_INVALID`, 403 `CSRF_REJECTED`, 413, 415, 429 |
| `POST /sessions/logout` | 204 | 400, 401 `ACCESS_TOKEN_EXPIRED` or `SESSION_INVALID`, 403 `CSRF_REJECTED`, 413, 415. The 429 of the draft goes |
| `GET /sessions/current`, `GET /sessions` | 200 | 401 `ACCESS_TOKEN_EXPIRED` or `SESSION_INVALID`, and 400 for list parameters |

- 404 and 409 disappear from refresh. New codes in use: `ACCESS_TOKEN_EXPIRED`, `SESSION_INVALID`, `CSRF_REJECTED`. 401 carries `WWW-Authenticate: Bearer`.
- A missing credential is `SESSION_INVALID`. An invalid refresh clears the refresh cookie; a 503 never does.
- Login accepts an optional `deviceName` of 1 to 64 characters, shown in the session list and trusted for nothing. We do not store `User-Agent`.
- **C4:** the 503 of a refresh has the field `retrySafe`. `true` means that nothing was committed and the same token may be used again. `false`, no answer at all, or a 503 without the field, for example from a proxy, means: sign in again. Retrying then could trigger reuse detection.

**TypeScript**
```ts
authentication.login(command, context): Promise<Result<AuthenticationResult, LoginError>>
sessions.verify(accessToken): Promise<Result<VerifiedPrincipal, "ACCESS_TOKEN_EXPIRED" | "SESSION_INVALID">>
sessions.refresh(refreshToken, context): Promise<Result<SessionCredentials, RefreshError>>
sessions.logout(credential, context): Promise<Result<void, LogoutError>>
sessions.current(principal) / sessions.list(principal, page)
sessions.recordActivity(principal): Promise<boolean>
```

**OpenAPI.** All variants get names, such as `AuthenticatedNative` and `ChallengeRequired`. A script produces one file per profile that contains **only implemented operations**; CI fails if they are out of date. The full draft stays the design baseline.

**Compatibility.** Nothing is published. Hosts must add `mfa.mode`, `accessTokens`, `keys.accessToken` and a transport profile. The three M2 routes use no cookie, so they get no CSRF check. Only their answer time changes, see [A8](#a8-limits-hashing-and-timing).

**Browser tests.** Playwright 1.66.1, a **new development dependency**, with Chromium and WebKit against the example over local HTTPS. WebKit matters because its cookie rules differ. No product user interface. Codex later needs the per-profile OpenAPI file, the refresh rule above and the cookie table; that is a separate task.

**Accepted when** real answers match the file of their profile, each profile refuses the fields and credentials of the others, and the browsers confirm creation, use, rotation and clearing of cookies and every CSRF refusal.

## A8. Limits, hashing and timing
| Limit | Value | Source |
|---|---|---|
| Login per IP | 30 per minute, 1 to 30 | SEC-001 |
| Refresh per session, current token only | 10 per minute, 1 to 10 | SEC-001, C5 |
| Reuse that could not be committed, per session | 10 per minute, fixed | **New**, see [A4](#a4-sessions-and-refresh-tokens) |
| Refresh per IP | 300 per minute, 30 to 600 | **New**, because unknown tokens have no session to count. Not for a used token of a live session |

Order for login: input, CSRF, limit per IP, then the paced part: read, hash, decide. No lock is held while hashing. Login and registration share the one bounded queue.

**Timing.** Login hashes once for every kind of account, so a full queue delays all of them alike. What differs is the database work around the hash: a few writes for an active account, none for an unknown one. The minimum answer time of 500 ms hides that only while the whole answer takes less. M2 showed that one client can push registrations beyond it on a slow server.

| Option | Consequence |
|---|---|
| **Fixed time for the database work, besides the minimum (recommended)** | The read before the hash and all work after it each take at least 100 ms, also when they fail. What is left is the queue and the hash, which do not depend on the account. So a full queue no longer matters. Answers stay at 500 ms while queue and hash take less than 300 ms; above that, up to 200 ms are added. The pause comes after the transaction and outside the queue, so it holds no lock, connection or hash place |
| Round up to the next multiple of the minimum | Our first proposal, rejected in review. An attacker can fill the queue so that the work ends just at a step. In the simulation of the reviewer, a difference of 2 ms then changed 3% to 16% of the answers |
| Set the minimum above the time of a full queue | The README already advises it. Depends on every Host measuring correctly, and makes every login slow: 1,125 ms at 125 ms for each hash |
| Equal writes for unknown accounts | Anyone could fill tables, and equal statements are still not equal time |

The same fixed time covers all database work after the hash at registration: the email limit and the business transaction with its repeats. That is the open [M2 risk](M2-REPORT.md#9-remaining-risks). This extends M2 decision A9 and needs approval. Resend and confirm keep the minimum only.

**What remains visible:** database work over 100 ms, for example in an overload or when many logins for one account wait for its lock, which cannot happen for an unknown one (the reviewer measured 80 ms for 100 at once); and hashes with outdated parameters after a policy change, which take a different time than the dummy hash. Such a change needs its own timing review. Also visible is a partial database fault: when the work after the hash fails for an existing account only, for example because its row stays locked for about 9 seconds, it answers 500 or 503, and an unknown address still gets the normal refusal. The maintainer accepted this on 2027-01-02. The 100 ms are a proposal. Nothing of this is measured yet: M3.1 does that before the login code is final.

**Availability.** At the 7.8 hashes a second measured on the CI host (SP-004), 16 clients that each use their full 30 logins a minute occupy the queue completely. Everyone else then gets 503, on familiar devices too. Nothing is counted or locked. The global limit and load tests stay in M7.

**Accepted when** the measurement covers unknown, pending, active, suspended and locked accounts, idle, behind a full queue, and with the queue filled so that the work ends near the minimum answer time, and with parallel logins for one account from two replicas; tests cover the limits for unknown, used, ended and current refresh tokens; and the limits hold across two replicas.

## A9. Migration, retention and events
**Migration.** One new file. The M2 file stays unchanged. It adds five tables and allows one more message type. M2 processes keep working on the new schema. Order: migrate, workers, then API. The startup check must look for an M3 table, or an API on an old database would start.

| Table | Runtime | Maintenance |
|---|---|---|
| `sessions`, `refresh_tokens` | Read, insert, update | Delete sessions 30 days after the end; tokens follow |
| `authentication_lockouts` | Read, insert, update | None, rows go with account or device |
| `familiar_devices` | Read, insert, update, delete | Delete expired |
| `rejection_counts` | Read, insert, update | Delete after 90 days |

Maintenance sees only IDs and times, never digests. The product role gets nothing.

**Events**

| Event | When | Bounded by |
|---|---|---|
| `AUTHENTICATION_ATTEMPT` | Completed login | Login limit per IP |
| | Counted failure of an active account | Lockout: five per lock |
| `AUTHENTICATION_LOCKED` (new name) | A lock starts | Lockout |
| `SESSION_CREATED`, `SESSION_REVOKED` | With reason | Logins |
| `REFRESH_TOKEN_REUSE_DETECTED` | With a notice by email | Once per session |
| `RATE_LIMIT_EXCEEDED`, `CSRF_REJECTED`, and `AUTHENTICATION_ATTEMPT` for every other failure | Counted only | `rejection_counts` |

`rejection_counts` holds type, scope and count per minute, without addresses, accounts or pseudonyms.

| Option | Consequence |
|---|---|
| **Count in the process, write at most once a second and at shutdown (recommended)** | Few writes even in an attack. A crash loses up to one second of counts. While the database is down, counts stay in memory, one number per type, scope and minute, and are written when it returns; a crash in that time loses them |
| Write every refusal at once | Nothing is lost, but anyone can cause a database write with each refused request, also before any limit |
| First refusal per window only | The volume of an attack stays unknown |

SEC-005 says "never by dropping them silently". The recommendation accepts the loss at a crash and needs approval for that.

**Data classification**, additions to [A8 of M2](M2-CHECKPOINT-A.md#a8-data-classification):

| Class | Data | Protection | Kept |
|---|---|---|---|
| Secret, never stored | Access, refresh and device token | Released only after commit. Never in logs, errors, events or URLs | Request |
| Secret, stored protected | Digests of refresh and device tokens | SHA-256 of 256 random bits | 30 days after the session ends; device until expiry |
| | Signing key | Secret store of the Host | Rotation rules |
| Personal | Device name, session times, failure times | Visible to the owner only. Failure times to nobody | With session, counter or account |
| Internal | Counts of refusals | No identifiers | 90 days |

**Accepted when** the migration passes on an empty and a populated M2 database, twice, and after a failure; rights tests cover each row; a flood of refusals causes at most one write per second, process and scope; and the leak search finds none of the secrets above.

## Security risks
| Risk | Response | Remains |
|---|---|---|
| Login shows whether an address exists | Same answer, one hash, fixed time for database work (A2, A8) | Overloaded database; to be measured |
| Stranger locks an owner out | Familiar devices (A1) | Owners without one |
| Stolen refresh token | Rotation, reuse ends the session, limit cannot hide it (A4) | Use until the next refresh of the victim |
| Reuse detected, but the notice cannot be encrypted | 503 and an alert; detected again at the next use, up to a minute after the key is back (A4) | The thief's session until then. If the victim signed in again meanwhile, their old token is gone, so at worst until the absolute deadline (A6) |
| Token accepted without the database | No such path; 503 (A6) | None known |
| Missing MFA mistaken for success | No session, start refuses the modes (A2) | `DISABLED` does not meet ASVS V6.3.3 |
| CSRF or wrong CORS | Own `Origin` check, header, `SameSite` (A7) | Scripts injected into the page of the product |
| Login used to exhaust the server | Limits, bounded queue (A8) | Many clients together, M7 |
| Implementer and reviewers share a model family | Real tests, deliberate faults, human review | Shared blind spots |

## What approval means
Approving A1 to A9 accepts the recommendations, the six conflict proposals, `jose` 6.3.1 as runtime dependency and Playwright 1.66.1 as development dependency. Specifications, ADRs, data model and the OpenAPI draft are then changed accordingly, and M3.1 starts. Production code waits for Checkpoint B.

These change or interpret an approved rule, so they deserve a separate look:
1. **C1:** login never says "verify your email".
2. **C2:** revoking other sessions moves to M4, so one M1 gate is split.
3. **C5:** reuse detection comes before the refresh limits of SEC-001.
4. **C6:** an administrator without MFA gets the generic failure, not the 503 of SEC-006.
5. **A3, rule 2:** after a lock, five new failures are needed.
6. **A4:** a reuse that cannot be announced is not committed, as SES-003 requires, and the session stays alive until the next use, at worst until its absolute deadline.
7. **A8:** fixed time for database work, also at registration.
8. **A9:** a crash can lose refusal counts that were not written yet.
