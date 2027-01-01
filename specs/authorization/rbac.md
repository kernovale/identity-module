# Product RBAC (AUTHZ-001–004)
- AUTHZ-001: flat RBAC, union of active assigned roles + active catalog permissions. Zero/multiple roles, default deny; no direct user permission, wildcard, hierarchy, explicit deny or super-admin bypass. Unknown/empty hasAll/hasAny requirements deny; current authority from primary DB on every protected request, role changes effective without token regeneration. Authorization disabled means permission-based routes deny and admin endpoints unavailable; owner self-service via verified ownership not role.
- AUTHZ-002: code-owned Permission Catalog, domain.resource.action with at least three dot-separated segments, each starting with a lowercase letter followed by lowercase letters, digits or underscores; reserve identity.* for module admin, no runtime create arbitrary permissions. Role codes UPPER_SNAKE_CASE, SYSTEM deployed or CUSTOM runtime; retired codes never reused. Protected Role managed only trusted deployment, cannot edit/assign/revoke via runtime. Default optional low-privilege deployment role assigned at activation in same transaction, never by registrant. It must hold no identity.* permission; startup fails otherwise. Its assignment locks only the account, not the authorization gate.
- AUTHZ-003: permission-use separate from delegation. Deployment-managed actor-role allowlists (assignableRoleCodes, manageablePermissionCodes, allowCustomRoles). Mutation checks actual target role and permission diff against allowed set, no self assign, no editing own applicable role, no nondelegable or protected role; gate actor/target rechecks under transaction, grant + audit. Protected admin lifecycle only trusted operator, no hidden bypass. Example product `investment.watchlist.manage` authorizes action type, product must enforce object ownership.
- AUTHZ-004: core separate resource authorization; V1 no organizations/tenants. V1.1 optional organization extension: separate scoped membership, admin invite only (no public search/lobby), no automatic product-level permission inheritance. Separate future spec.

```mermaid
flowchart TD
  P[Verified principal] --> C[Check current account/session and roles]
  C --> R[Active assigned roles]
  R --> U[Union of active permissions]
  U --> Q{Requested valid permission?}
  Q -->|No| D[Deny]
  Q -->|Yes| B[Host resource ownership policy]
  B -->|Pass| A[Allow action]
  B -->|Fail| D
```

Acceptance: missing/unknown/empty permissions deny; multiple role union; immediate permission removal effective; retired role/permission cannot reuse code or grant privilege; default role atomically low privilege, marked as default in the database, without identity.* permission (checked at startup, at activation, and when permissions of a marked role change; the mark stays while accounts hold the role), and assigned without waiting for the authorization gate; unauthorized protected role mutation rejected; same-account and delegation escalation attempts denied; transaction recheck; resource owned by another account denied by host; RBAC disabled no permission route bypass.
