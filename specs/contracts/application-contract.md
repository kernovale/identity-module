# Public TypeScript Application API (API-001)
Core uses domain-oriented services, wrapped by createIdentity factory facade. TypeScript example is schematic; parameters and return types finalized in individual feature specs and candidate OpenAPI after M0/M1.
```ts
interface IdentityModule {
  readonly authentication: AuthenticationService;
  readonly accounts: AccountService;
  readonly passwords: PasswordService;
  readonly emails: EmailService;
  readonly externalIdentities: ExternalIdentityService;
  readonly mfa: MfaService;
  readonly sessions: SessionService;
  readonly reauthentication: ReauthenticationService;
  readonly authorization: AuthorizationService;
  readonly administration: IdentityAdministrationService;
  readonly audit: SecurityAuditService;
}
type Result<T, E> = { ok: true; value: T } | { ok: false; error: E };
type AuthenticationResult =
  | { kind: "AUTHENTICATED"; session: SessionCredentials }
  | { kind: "CHALLENGE_REQUIRED"; challenge: AuthenticationChallenge };
```
| Service | Exposed responsibility |
|---|---|
| Authentication | register, login, complete restricted challenge |
| Account | read self profile, update profile, delete |
| Password | set/change/request/confirm reset |
| Email | verify / resend / request, verify, cancel change |
| ExternalIdentity | start/complete OIDC intent, link/unlink |
| MFA | enroll/confirm, TOTP/recovery verify, status, replacement, regenerate codes |
| Session | M3: `authenticate`, `refresh`, `logout`, `endReplaced`, `current`, `list`, `recordActivity`, and for transport adapters `endUndelivered`. M4, with a grant: revoke another session, logout-all |
| Reauthentication | start/confirm purpose + target, session replacement & one-use grant |
| Authorization | hasPermission / hasAllPermissions / hasAnyPermission (unknown or empty deny) |
| Administration | scoped account, session, role and permissions management |
| Audit | M3: `countCsrfRejection` for transport adapters. Later: sanitized security event queries |

VerifiedPrincipal is produced only by trusted server verification (e.g. current signed access credential + primary DB check); never accept an untrusted caller's accountId as actor. Type branding is compile-time only, so Core also remembers the objects it created and refuses a copy ([M3 decision A7](../../docs/milestones/M3-CHECKPOINT-A.md#a7-transport-and-http)). Recheck current state/permission in application and transaction as necessary, not only guard. No public repository mutations, Prisma models, raw database transaction object, encrypted secret, password hash, key material or internals. Ports for adapters can be exported as public types under controlled subpath. Expected failures typed; HTTP mapping is adapter only. Expose minimal account/session read model, types for policy, commands and results. Device names untrusted metadata. Direct credential result is server-only and transported by adapter; never serialize it indiscriminately.

Use a typed UnitOfWork.run(callback with transaction-bound ports); commit expected security failure mutations, rollback transactional fault. No network or slow KDF inside transaction. API activity touches conditional on current session and actual authorized meaningful operation, never polling/refresh or denied.
