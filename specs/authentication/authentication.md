# Registration and Authentication (AUTH-001–004)
**Endpoints:** see [OpenAPI draft](../../docs/api/openapi.v1.yaml).
## AUTH-001 Registration & activation
Email+password valid policy input. Registration, resend verification and password-reset request return generic 202 after input and coarse rate admission; no existence-dependent public response or timing signal (dummy work where permitted, and a minimum answer time, see [A9](../../docs/milestones/M2-CHECKPOINT-A.md#a9-decisions-after-the-first-m2-report)). New pending claim + credential + verification action + outbox transaction (over the email limit without a verification action, see [email](../email/email.md)); first verification does not automatically login. Pending maximum age 24h; secure reclamation: require original credential and verification proof to activate existing pending credential, or restart registration using verified email proof and a freshly chosen password; invalidate previous unknown credentials/proofs. Never enable attacker-selected password merely by clicking email. Email may be released after pending expiry under lock.
## AUTH-002 Password Login
Independently configurable registration & login providers. Apply rate limits and bounded KDF work before checking credentials, normalize email, verify Argon2id outside lock, revalidate account/credential/security version within UoW; closed/locked/invalid states yield generic public failure, update counters when needed. Successful primary authentication either completes policy or returns restricted challenge. MFA and admin policies cannot be bypassed. If email unverified require restricted proof; no full normal session.
## AUTH-003 Challenges
Discriminated authentication result AUTHENTICATED or CHALLENGE_REQUIRED. Types MFA_TOTP, MFA_ENROLLMENT, MFA_RECOVERY, EMAIL_VERIFICATION, ACCOUNT_LINKING. Opaque high-entropy restricted challenge tied to account, purpose, security version, optional originating session/browser binding, expiry and max attempts. Single-use stage/transition; no access to protected resources. MFA challenge 5m, 5 attempts; enrollment 10m. Careful failure counting, challenge replay denied, only one valid completion. Other action tokens follow purpose-specific policy.
## AUTH-004 Finalization
Create session only after every applicable verification, with fresh current state in transaction (default role on activation, admin MFA). Issue new access/refresh credentials only after commit. Account enumeration-safe failure and no public account/lockout metadata. CSRF mode verified by adapter. See [session](../session/session.md).

```mermaid
flowchart TD
  A[Register with valid input] --> B[Pending email claim and password]
  B --> C[Outbox verification notification]
  C --> D[Explicit POST proof and safe credential validation]
  D -->|Valid and appropriate credential| E[Activate account]
  D -->|Unsafe stale credential| R[Verified-owner restart with fresh password]
  R --> E
  E --> L[Login separately]
  L --> P{Valid primary authentication?}
  P -->|No| F[Generic failure and permitted audit/counter]
  P -->|Yes| M{Further verification required?}
  M -->|Yes| CH[Restricted challenge]
  CH --> T{All policy requirements satisfied?}
  T -->|No| CH
  T -->|Yes| S[Commit session and credentials]
  M -->|No| S
```
## Acceptance
- AUTH-001: existing/new/suspended requests do not disclose existence (shape/status; timing measured); pending expired proof rejects; resend invalidates previous; pre-hijacked pending registration never activates unknown password; email verification never auto-login.
- AUTH-002: invalid or blocked attempts generic, bounded KDF, lockout and rate policy effective; credential mutation between verify/commit rejects stale proof; valid active login succeeds only if all policies met.
- AUTH-003: expired/consumed or wrong purpose challenge rejects; simultaneous correct submissions cannot both create session; challenge cannot access products.
- AUTH-004: session and credentials atomic; commit failure does not expose token; mandatory admin MFA and optional enrolled MFA enforced.
