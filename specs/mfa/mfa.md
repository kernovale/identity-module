# TOTP and Recovery (MFA-001–004)
- MFA-001: DISABLED means no new enrollment, never bypass enrolled factors; OPTIONAL verifies if enrolled; REQUIRED restricts login to enrollment before normal session. The Host must choose the mode explicitly, otherwise startup fails; only REQUIRED meets ASVS V6.3.3. Administrators require active local TOTP even when optional. V1 one active authenticator and one pending replacement, 10m setup expiry. Active factor remains valid until replacement commit. TOTP RFC 6238, 6 digits, 30s, ±1 step window; encrypted secret with AES-256-GCM and purpose-specific key; return secret only at setup. Verify using vetted library, consume accepted timestep atomically, never accept same/lower used timestep; protect against replay across challenges.
- MFA-002: login challenge 5m, max 5 attempts, shared account budget 10 attempts/15m across TOTP/recovery, separate password counters. Verify only after primary authentication via restricted token. No full session until policy satisfied. Low entropy input format exact; failure counters commit. If MFA required, enrollment flow validates new factor before normal session.
- MFA-003: 10 recovery codes per batch, each 128 bits random/keyed digest, show once and atomically consume. After primary proof, valid code opens restricted replacement flow, not normal session; replace factor and revoke prior batch, generate new codes, revoke sessions and notify; replacement only after proof of new TOTP. No email-only MFA reset/admin bypass. Lost both factors: no self-service V1, incident/support policy does not bypass MFA. No raw codes in query/log.
- MFA-004: authenticated setup/replacement/disable/regenerate uses purpose grant and policy; confirming a pending setup needs no second grant (REAUTH-002); protected/required MFA cannot be disabled. Successful sensitive mutation increments security version, revokes sessions and notifies. For initial required enrollment/recovery, new full session created only after policy satisfied and old sessions invalidated. GET /me/mfa returns safe status only. Previously active authenticator retained on failure/expiry.

```mermaid
flowchart TD
  P[Primary proof valid] --> M{TOTP policy and enrollment}
  M -->|No MFA required| S[Session]
  M -->|Required and not enrolled| E[Restricted enrollment]
  M -->|Active TOTP| C[MFA challenge]
  C -->|Valid unused TOTP| S
  C -->|Recovery code| R[Restricted recovery]
  R --> E
  E -->|Confirm new TOTP| V[Atomic factor activation / replace, revoke obsolete sessions]
  V --> S
  C -->|Invalid / expired / reused| F[Reject and record attempt]
```
Acceptance: policies enforce active TOTP and required/admin; replay same timestep across parallel requests fails; time window limits ±1; pending expiry and old factor unchanged; challenge max and shared attempts; recovery only once, cannot get session before new factor; regenerated codes invalidate old; last/required factor not removed; no GET secret/codes; revoke and notify atomic.
