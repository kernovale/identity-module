# PostgreSQL Data Model
**Status:** approved logical design; the [M2 migration](../packages/identity-prisma/prisma/migrations/20270101000000_registration/migration.sql) is authoritative for the tables it creates. The others are logical. PostgreSQL 18 reference, schema `identity`, each product has own deployment/DB. No database triggers. The 25 logical tables are below. M2 creates 12 of them (1, 2, 4, 11, 15 to 18, 20 to 23) plus the gate ([decision A5](milestones/M2-CHECKPOINT-A.md#a5-schema)). The [M3 migration](../packages/identity-prisma/prisma/migrations/20270102000000_login_sessions/migration.sql) adds 13, 14, 19, 24 and 25 ([decision A4](milestones/M3-CHECKPOINT-A.md#a4-sessions-and-refresh-tokens)).

## Common conventions
Application-generated UUID v4 for identity rows (composite keys and normalized email registry where appropriate), snake_case, UTC TIMESTAMPTZ, binary digests/ciphertext BYTEA, text/VARCHAR + CHECK for finite types, NOT NULL where applicable, explicit FK/delete rules. Database-native constraints and partial indexes preserved through version-controlled SQL migrations, not only ORM declarations. Use deterministic normalization and collation for email equality. Store no raw password, refresh token, recovery code or action token. Cipher columns carry key id, nonce, authenticated ciphertext/tag; never reuse GCM nonce per key. Expiry is tested at execution, not index predicates with NOW(). Times below are logical, not final DDL.

## Account, email and credential model
```mermaid
erDiagram
    accounts ||--o{ account_email_claims : owns
    accounts ||--o{ email_change_requests : requests
    accounts ||--o| password_credentials : has
    accounts ||--o{ external_identities : links
    accounts ||--o{ mfa_authenticators : configures
    accounts ||--o{ recovery_code_batches : owns
    recovery_code_batches ||--o{ recovery_codes : contains
    email_change_requests o|--o| account_email_claims : reserves
    accounts {
      uuid account_id PK
      string status
      int security_version
    }
    account_email_claims {
      string normalized_email PK
      uuid account_id FK
      string claim_type
      timestamp verified_at
    }
    external_identities {
      uuid account_id FK
      string issuer
      string subject
    }
```

| # | Table | Logical fields / invariants |
|---:|---|---|
| 1 | accounts | account_id PK; status PENDING_VERIFICATION / ACTIVE / SUSPENDED / DELETED; display_name, avatar_url nullable; security_version monotonic; created_at, updated_at, activated_at, deleted_at. activated_at is empty while pending and required when active or suspended; it separates a registration that was never completed from a deleted account. No duplicate email column. Tombstone survives normal deletion. |
| 2 | account_email_claims | normalized_email PK globally within deployment; original_email; account_id FK; claim_type CURRENT or RESERVED; verified_at, expires_at (24h pending; 72h from verified reservation as applicable), created_at; optional email_change_request_id. Partial unique each account CURRENT and RESERVED. One global claim registry makes collision checking atomic across current/reserved/new accounts. |
| 3 | email_change_requests | request_id PK; account_id FK; target_normalized_email (and original representation as needed); status pending/verified/completed/cancelled/expired; requested_at, verified_at, eligible_at, expires_at, finished_at; security_version. At most one active request per account. |
| 4 | password_credentials | account_id PK/FK; Argon2 PHC-format hash, updated_at, optional credential revision or equivalent compare-and-set marker; never password plaintext. Unique one credential/account. |
| 5 | external_identities | external_identity_id PK; account_id FK; provider (GOOGLE V1), issuer, subject, linked_at; UNIQUE (issuer, subject), UNIQUE (account_id, provider). No provider access/refresh token; provider email is not canonical identity. |
| 6 | mfa_authenticators | authenticator_id PK; account_id FK; type TOTP; status PENDING/ACTIVE (remove obsolete records or record lifecycle via audit); encrypted secret, key_id, nonce/tag; last_used_time_step; expires_at for pending, created_at/activated_at. A pending row also holds the setup session ID, the security_version snapshot and an attempt count, because it authorizes its own confirmation (REAUTH-002). Partial unique one active and one pending per account. |
| 7 | recovery_code_batches | batch_id PK, account_id FK, status ACTIVE/REVOKED, created_at, revoked_at; unique active batch per account. |
| 8 | recovery_codes | code_id PK, batch_id FK, keyed digest + key_id, consumed_at; unique digest within batch, consume once atomically. Never return stored digest. |

### Claim transitions
```mermaid
flowchart TD
  A[Account A owns current email] --> R[Reserve proposed email in single registry]
  R --> V{New email verified?}
  V -->|No / expires| X[Release reservation]
  V -->|Yes| C[24-hour cooling period]
  C -->|Cancel or expire| X
  C -->|Eligible and all checks valid| T[One transaction]
  T --> S[Release old current and promote reserved]
  S --> Q[Increment security version, revoke sessions, audit and notify]
```
Normalize by ASCII local part, IDNA ASCII domain and uppercase for deterministic lookup; keep original for display. No plus/dot folding, no backup email. Provisioning conflicts handled generically publicly. Pending account age maximum 24h; verification tokens 1h, resend invalidates older proofs; reclamation must establish verified email ownership and safe new credential, never activate attacker-chosen password. Verified change reservation expires 72h from verification; old email remains current before swap. Release on cancel/expiry, no early new-email login. Account deletion releases claim and credentials/assignments; new registration gets new UUID; product data intentionally not cascading.

## Authentication / session records
```mermaid
erDiagram
    accounts ||--o{ authentication_challenges : initiates
    accounts o|--o{ oidc_transactions : binds
    accounts ||--o{ security_action_tokens : owns
    accounts ||--o{ reauthentication_grants : owns
    accounts ||--o{ sessions : has
    sessions ||--o{ refresh_tokens : rotates
    sessions ||--o{ reauthentication_grants : binds
    refresh_tokens o|--o| refresh_tokens : successor
    sessions {
      uuid session_id PK
      uuid account_id FK
      int security_version
      timestamp idle_expires_at
      timestamp absolute_expires_at
      timestamp revoked_at
    }
    refresh_tokens {
      uuid refresh_token_id PK
      uuid session_id FK
      uuid previous_token_id FK
      bytes token_digest
      timestamp consumed_at
    }
```

| # | Table | Logical fields / invariants |
|---:|---|---|
| 9 | authentication_challenges | challenge_id PK, account_id FK, purpose/type, opaque token digest, optional originating session/context, security_version, expiry, attempt count/max, consumed_at, stage/state. Restricted; no general session. |
| 10 | oidc_transactions | transaction_id PK, intent LOGIN/LINK/REAUTH, nullable account/session binding, security_version when bound, state digest UNIQUE, nonce digest or equivalent safe value, encrypted PKCE verifier, browser-binding digest, allowlisted redirect key, created/expiry/consumed; optional restricted continuation reference. State single use. |
| 11 | security_action_tokens | token_id PK, account_id FK, purpose, format LINK or OTP, digest and key_id if keyed, target email/change request binding, security_version, expiry, attempts/max, consumed_at. Prior issuance invalidation transaction; low entropy codes use HMAC. |
| 12 | reauthentication_grants | grant_id PK, account_id/session_id FK, token digest UNIQUE, purpose, target fingerprint (canonical non-secret operation fields), security_version, expiry, consumed_at. Bound to replacement session after reauth. |
| 13 | sessions | session_id PK, account_id FK, security_version snapshot, primary method, MFA evidence, created_at, last_activity_at, idle_timeout_seconds snapshot, idle_expires_at, absolute_expires_at, revoked_at/reason; optional display device name. JWT sid refers here; no access token records. |
| 14 | refresh_tokens | refresh_token_id PK, session_id FK, token_digest UNIQUE, previous_token_id nullable, issued_at, consumed_at. No own revocation marker: the session decides. One family per session; unique previous_token_id + composite FK enforcing same session; partial UNIQUE current token per session. Preserve consumed history until family terminal then retention; no grace/replay cache. |

## Product authorization and security records
```mermaid
erDiagram
    accounts ||--o{ account_roles : assigned
    roles ||--o{ account_roles : contains
    roles ||--o{ role_permissions : grants
    permissions ||--o{ role_permissions : referenced
    accounts ||--o{ authentication_lockouts : counters
    accounts o|--o{ security_events : subject
    security_events o|--o{ outbox_messages : notifies
    roles {
      uuid role_id PK
      string code UK
      string type
      string status
    }
    permissions {
      uuid permission_id PK
      string code UK
      string status
    }
    account_roles {
      uuid account_id PK, FK
      uuid role_id PK, FK
    }
    role_permissions {
      uuid role_id PK, FK
      uuid permission_id PK, FK
    }
```
Security events and outbox links in diagram are logical, not required cascading FKs.

| # | Table | Logical fields / invariants |
|---:|---|---|
| 15 | roles | role_id PK, code UNIQUE immutable, type SYSTEM/CUSTOM, protected flag, default-role mark (written only by deployment), status ACTIVE/RETIRED, name/description, timestamps. Never reuse retired code. Protected policy code-owned. |
| 16 | permissions | permission_id PK, code UNIQUE immutable, status ACTIVE/RETIRED, description; catalog deployed from code; no arbitrary UI creation. |
| 17 | account_roles | account_id + role_id composite PK/FKs, assigned_at, assigning actor metadata as appropriate; hard remove relation with audit. |
| 18 | role_permissions | role_id + permission_id composite PK/FKs, timestamps; hard remove relation with audit. |
| 19 | authentication_lockouts | lockout_id PK; account_id FK, category PASSWORD/MFA and optional device_id, unique together also when device_id is empty; recent failure times (sliding window, at most 4), level 0 to 5, locked_until, updated_at. Empty device_id is the general count. Atomic admission, blocked attempts do not extend. |
| 20 | rate_limit_buckets | scope + keyed pseudonymous identifier + window/bucket key; count, window_start/end, expiry; atomic UPSERT/conditional count, distributed across replicas; never raw low-entropy identifiers where avoidable. Fixed windows only; sliding budgets use table 23. |
| 21 | security_events | event_id PK, event_type, occurred_at, outcome, actor/subject/session references where appropriate, trace_id, sanitized structured metadata. No secret or raw body. Avoid cascading FKs; allow controlled privacy retention. |
| 22 | outbox_messages | message_id PK, type, correlation/event id optional, encrypted payload/key_id/nonce/tag, creation/expiry, status PENDING/LEASED/DELIVERED/FAILED/EXPIRED/CANCELLED, attempt count, next_attempt_at, lease_until, claim token, completed_at, sanitized last_error. At-least-once; fencing on completion, no SMTP in transaction. A final state has no payload. CANCELLED when its proof is replaced or used. Type DISCARDED holds an encrypted filler, is never sent and ends as DELIVERED. |
| 23 | rate_limit_attempts | scope + keyed pseudonymous identifier; recent attempt times, expiry. Sliding budgets: email codes per recipient, emails per address and hour, 60 s between emails. Checked and extended in one statement. |
| 24 | familiar_devices | device_id PK, account_id FK, secret digest UNIQUE, security_version, created_at, last_used_at, expires_at. Issued only by a completed login; the 20 last used per account stay. Selects a failure count, never authenticates. |
| 25 | rejection_counts | event type + scope + minute PK, count. Refused requests without addresses, accounts or pseudonyms. Kept 90 days. |

## Transaction and concurrency matrix
| Operation | Required atomic set |
|---|---|
| Register/activate | account + unique claim + credential or restricted verification proof + default role on activation + security action/outbox/audit |
| Email change | lock account; reserve, verify, cool, finalize; swap claims, version increment, revoke sessions, invalidate stale proofs, notify both |
| Password/MFA credential change | revalidate current proof/version/credential; change, security version, revoke, consume grant, audit/notify |
| Refresh | lock account/session/token, revalidate time/version; consume-old/create-new or revoke on reuse; commit audit/outbox |
| TOTP/recovery | compare last-used step or code consumption under lock; update counter, challenge; only intended transition |
| Admin change | gate authorization updates, actor/target recheck; immutable protected role, delegation and target checks; consumption and audit with mutation |
| Outbox delivery | claim lease in short transaction; network outside; ownership compare-and-set on finalization |

Lock ordering and exact isolation verified with real concurrent connections, including same account operations and cross-actor admin changes. Lock candidate account(s) before dependent rows; do not let workers acquire locks in reverse order. Constraints map conflicts to safe results (no raw SQL error). No global admin transactions that hold locks across external calls.

**Authorization gate:** `authorization_gate` is an addition to the 25 tables above. It holds one fixed row, created by the migration, which role and permission changes lock first, always in a read committed transaction. The one exception is the default role at activation, which locks only the account (AUTHZ-002). Runtime can lock but not add, change or delete it; the product role has no access. A missing row refuses the change. Tested in SP-003.

## Indexes and retention
- Lookup indices: accounts status/creation, claim PK and owner/type, OIDC state and expiry, challenge/grant digest + expiry, session account/status/deadlines, refresh token digest and family chain, role assignments both directions, events time/type/subject, outbox status/next attempt/lease, expired security rows. Partial unique predicates only on stable persisted flags.
- Expired temporary proofs cleaned after 24h; pending accounts expiry 24h (security validity enforced before cleanup); verified email change reservation expiry 72h; terminated sessions and refresh history retained for 30d after family terminal; security audit 90d, operational logs 30d, outbox metadata 7d after terminal. Clean encrypted payload immediately when unnecessary; honor privacy and legal requirements through host policy.
- Trusted host hard purge only, not public API. Soft deletion revokes sessions, releases claims, removes credentials/role edges, preserves permitted tombstone/audit until controlled purge. No restore of deleted account, no business-data cascade.
- Scheduled cleanup is a Host job with its own maintenance role, not the API or worker. It records each run so that the Host can alert on missed ones, and runs in batches with deterministic lock order; security expires even if worker is delayed.

## Verification
SP-002 must establish separate Prisma migration history (including shadow and upgrade paths); SP-003 validates constraints/locks and transactional outcome persistence. No generated SQL or production DDL is included. See [spikes](technical-spikes/README.md).
