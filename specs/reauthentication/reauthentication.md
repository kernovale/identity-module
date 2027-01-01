# Sensitive Reauthentication (REAUTH-001–002)
- REAUTH-001: explicit operation purpose + concrete target (and canonical non-secret mutation fields for admin) bound to server-verified actor, current session and security version. Require fresh primary (password or fresh same Google OIDC transaction) and enrolled/required MFA. Separate challenge from normal login; must never elevate privilege. Google proof freshness does not guarantee newly entered password. After successful proof, replace session ID/access/refresh credentials, end old session, retain original absolute and idle deadlines (no extension by rotation), issue 5m one-time opaque grant bound to new session/version/purpose/target. Return only after commit; client single-flight coordinates refresh vs rotation; old session invalid. No generic blanket recent-login override.
- REAUTH-002: consume grant in same transaction as authorized mutation; revalidate session, account, permission/delegation and current target/diff. Wrong target/actor/purpose, expired/used grant or changed security version reject. Rollback on transaction failure; no grant reuse after committed mutation. Sensitive security-version changes revoke all sessions including replacement; client must sign in again. Reauth for admin writes, account deletion, password set/change, email change, MFA changes/recovery, link/unlink, other-session revoke and logout all. Current logout no grant. TOTP confirmation no second grant: the pending setup, created with a grant, authorizes it for the same account, session and security version, within 10m, with limited attempts and once. Do not hash plaintext password into target fingerprint. Authenticated cancellations follow specific policy.

```mermaid
flowchart TD
  A[Session A and intended operation] --> P[Fresh primary plus required MFA]
  P -->|Success| TX[Atomic revoke A and create Session B]
  TX --> G[New credentials and 5-minute purpose-bound grant]
  G --> V[Recheck actor / permission / target / version]
  V -->|Valid| M[Atomic mutation and grant consumption]
  V -->|Mismatch / expired| D[Deny]
  M -->|Security version change| X[Revoke all including B]
```

Acceptance: A fails access and refresh after B commit; deadlines unchanged; no grant if commit fails; concurrent reauth/refresh cannot revive A; grant bound to exact actor/session/target/purpose; parallel mutation only once; permission removed between grant and use denies; password/MFA change revokes B. ASVS V7.2.4 mapped to this behavior, actual verification pending.
