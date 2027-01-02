# Email Ownership and Email Change (EMAIL-001–003)
- EMAIL-001: registration verification link default, 1h lifetime; resend invalidates prior, a refused resend keeps it; no automatic login. Registering a pending address again keeps its first password and counts as a resend. A registration over the email limit still creates the pending account, without an email. Register or resend for an active or suspended address sends a notice without a proof, which expires after 24h. Link points to confirmation page with the proof in the URL fragment, GET never changes state; explicit POST confirms. Require strong action token and safe pending credential handling (AUTH-001).
- EMAIL-002: optional email OTP for ownership verification only, 6 digits, keyed HMAC digest, 10m validity, 5 attempts, resend 60s and previous invalidation; shared recipient budget (10/15min attempts; email delivery 5/hour / 60s). Select allowed verification mode by deployment policy and issued challenge, not by caller downgrade. The client confirms with the address and the code; no handle is issued, and the code digest is bound to its own proof. Responses never show whether the address has an account. Never use Email OTP as normal MFA, recovery or TOTP fallback.
- EMAIL-003: authenticated change requires fresh primary + enrolled/required MFA and purpose grant. Atomically reserve unique new email (registry); verify new email; old email remains login identifier during 24h cooling, new email cannot login. Notify old address with scoped cancellable action token; allow authenticated cancellation with ownership checks or public token-bound cancellation. Verified reservation expiry 72h from verification, pending unverified reservation expires after 24h. Worker completes after eligible time under account lock only if state/reservation/version valid, no early login; release old claim, promote reserved, bump security version, revoke all sessions, invalidate stale actions, notify old + new, preserve Google subject. Cancellation/expiry releases reservation, never changes current. User can query own pending request.

```mermaid
sequenceDiagram
  participant U as User
  participant I as Identity
  participant DB as PostgreSQL
  participant W as Worker
  U->>I: Reauthenticate; request new email
  I->>DB: Reserve unique email + action + outbox
  W->>U: Verification notification
  U->>I: POST new email proof
  I->>DB: Verify / set eligibleAt + expiry
  W->>U: Old email cancellation notice
  Note over DB: 24-hour cooling; old email still current
  alt Cancellation or expiry
    U->>I: Cancel (session or scoped token)
    I->>DB: Release reservation
  else Eligible and current state valid
    W->>DB: Atomic swap, version, revoke, audit, outbox
    W->>U: Notifications to both addresses
  end
```

Acceptance: invalid/expired/replayed proof rejected; resend old OTP/link invalid; OTP cannot satisfy MFA; concurrent normalized email claim conflicts across registration/change; old login works during cooling, new login fails; cancel before commit succeeds, after commit cannot undo; worker early/late boundary and expired reservations; all old sessions revoked on successful swap; collision and rollback leave old claim intact; Google identity unchanged. Expiry must release unverified reservation after 24h; final column/timestamp mapping reviewed in M0.
