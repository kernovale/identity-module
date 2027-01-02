# Sessions and Refresh Tokens (SES-001–005)
- SES-001: hybrid JWT ES256 access token + authoritative PostgreSQL session; custom typ identity-access+jwt, kid, sub (account ID), sid, iss, aud, jti, iat, exp. No email, role or permissions. Validate allowlisted alg/type/key and issuer/audience/time plus current account ACTIVE, matching security_version, non-revoked session within idle and absolute deadlines on primary. Fail closed, invalid auth 401; infrastructure unavailable 503. No JWT-only fallback. Key rotation per SEC-002.
- SES-002: default access 5m, idle 30m, absolute 24h snapshot (configurable). No issue token beyond valid absolute deadline; effective access still requires session validity. Only explicitly authorized meaningful product activity extends idle (not refresh/poll/status; no resurrection); conditional current state update that locks the session row first and then decides, at most once a minute. Idle/absolute expired are terminal for authentication. Already authorized in-flight operations are not universally cancelled; next post-commit check denies. No product permission in JWT.
- SES-003: opaque refresh token 256-bit random, SHA-256 digest only, one family per sid. Atomic rotation consumes current and creates successor, unique one current + same-session predecessor FK; old kept for detection. Any valid consumed token presented to active family triggers strict reuse detection: commit revoke that session/family + audit/notify, no grace period, no other sessions revoked. Reuse in a live session is judged before any refresh limit ([M3 decision C5](../../docs/milestones/M3-CHECKPOINT-A.md#a4-sessions-and-refresh-tokens)). If its notice cannot be encrypted, nothing commits and the answer is 503. Terminal family returns generic invalid without resurrection. Unknown/invalid token generic; no token in URL/log. Use primary and short locks. Concurrency clients coordinate single flight; uncertain response do not retry old, reauthenticate, unless a 503 says `retrySafe: true`. Refresh no idle extension; release creds after commit only.
- SES-004: current/logout, list and safe summaries, revoke own other session, logout all. Current logout idempotent 204, no reauth, may use valid current refresh when access expired; only an expired access token is 401, because nothing ended ([table](../../docs/milestones/M3-CHECKPOINT-A.md#a6-activity-and-revocation)); clear cookie on trusted CSRF-protected request. Other session / all require reauth; no cross-account IDOR. Logout all security_version bump, revoke all including replacement session from reauth, invalidate stale challenges/grants. Revoking others and logout all follow with the grants in M4 and have no route before. No limit on parallel sessions; all are visible and, from M4, revocable. Session listing read-only safe device display; device metadata not proof.
- SES-005: security_version increments password reset/change, email swap, link/unlink, MFA/recovery-code changes, suspension/deletion, logout all. Individual logout and role changes do not increment; current authorization still checked. Terminated refresh history retained 30d after family terminal; cleanup never resurrects or silently discards active consumed lineage. Web BFF, direct SPA and native token profiles [HTTP contract](../contracts/http-api-contract.md).

```mermaid
sequenceDiagram
  participant C as Client
  participant S as Session service
  participant DB as PostgreSQL
  C->>S: Refresh R1
  S->>DB: Lock account/session/family
  alt Current and valid
    DB-->>S: Consume R1 and create R2; commit
    S-->>C: New access + R2
  else Previously consumed while active
    DB-->>S: Revoke family and write audit/outbox; commit
    S-->>C: Invalid session; sign in again
  else Invalid or terminal
    S-->>C: Generic auth failure
  end
```

Acceptance SES-001: malformed, wrong issuer/audience, alg/typ/kid, expired, suspended, revoked, stale version denied; DB unavailable 503; no fallback. SES-002: idle and absolute boundary tests, authorized activity only, no refresh prolongation or resurrection. SES-003: two real concurrent requests same token yields at most one rotation and final family revoked when reuse detected; audit committed despite rejection; uncertain result client no retry; digest-only storage. SES-004: logout idempotent; valid expired-access refresh logout; other/account ownership, logout all grant and version; next request denied. SES-005: sensitive changes invalidate, role change takes effect without JWT refresh, retention valid; cross-product credentials fail.
