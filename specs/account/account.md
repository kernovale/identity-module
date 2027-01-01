# Account and Lifecycle (ACC-001–004)
## Business rules
- ACC-001: stable app-generated UUID v4, not email/provider ID. Minimal optional display name/avatar; product profile belongs outside identity. Email unique through registry, original preserved and uppercase normalized, ASCII local part, IDNA ASCII domain, no plus/dot folding. No backup email. Credential record presence and verification separate from state.
- ACC-002: PENDING_VERIFICATION, ACTIVE, SUSPENDED, DELETED; lockout separate (temporary counters). No normal login unless ACTIVE; activation applies optional low-privilege default role transactionally, and is refused (503) while that role holds an identity.* permission. Suspension blocks normal access, revokes sessions and bumps security version; restore only SUSPENDED, does not restore sessions or MFA lockout. Pending account valid at most 24h; expiry enforcement independent cleanup.
- ACC-003: self Profile read/update only allowlisted displayName/avatarUrl; no mass assignment. API derives account ID from verified principal. Sensitive actions require fresh purpose-specific grant. Admin account read scope and protected-target restrictions per [administration](../administration/administration.md).
- ACC-004: soft deletion terminal; requires reauthentication, revokes sessions, increments security version, releases email claim/reservations, removes credentials / recovery / external identities / role links, invalidates challenges and audits. Retain minimal permitted tombstone, no restoration. Trusted host hard purge (no public admin API); host decides business data cleanup, no cascade. Re-register released email with fresh UUID.

```mermaid
stateDiagram-v2
    [*] --> PENDING_VERIFICATION
    PENDING_VERIFICATION --> ACTIVE: Verify and satisfy activation requirements
    PENDING_VERIFICATION --> DELETED: Expire or cancel
    ACTIVE --> SUSPENDED: Suspend and revoke
    SUSPENDED --> ACTIVE: Authorized restore
    ACTIVE --> DELETED: Verified deletion
    SUSPENDED --> DELETED: Trusted lifecycle decision
    DELETED --> [*]
```
The last transition is not public restore; actual suspended-account deletion path is trusted host governed, not an admin bypass. Pending cleanup may purge expired incomplete registration as governed by retention; verified claims must not be reassigned until atomic release.

## Acceptance
- ACC-001: equivalent normalized emails conflict (including concurrent current/reserved claim); lookup by immutable ID; no dot/plus folding; display original.
- ACC-002: pending or suspended credentials cannot create session; suspension revokes and restore does not resurrect; activation + default role atomic.
- ACC-003: user cannot choose another account or mutate status/roles/email using profile; no secret fields in read DTO.
- ACC-004: deletion atomically revokes/reclaims; repeated email produces different UUID; no product rows altered; deleted account cannot restore; purge privilege only host operator.
