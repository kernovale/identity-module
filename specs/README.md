# V1.0 Feature Specifications
**Status:** approved behavioral baseline with candidate contract details; all acceptance tests pending. Each listed requirement is mandatory in scope unless explicitly marked optional/policy-dependent. Requirement IDs were assigned during consolidation. No implementation or verification is claimed.

| Area | Specification | IDs |
|---|---|---|
| Core scope & configuration | [Core](identity-core/core.md) | INF-001–004 |
| Account lifecycle | [Account](account/account.md) | ACC-001–004 |
| Registration / login | [Authentication](authentication/authentication.md) | AUTH-001–004 |
| Password | [Password](password/password.md) | PWD-001–004 |
| Email | [Email](email/email.md) | EMAIL-001–003 |
| External identity | [OIDC](external-identity/oidc.md) | OIDC-001–004 |
| MFA | [MFA](mfa/mfa.md) | MFA-001–004 |
| Session | [Session](session/session.md) | SES-001–005 |
| Reauthentication | [Reauth](reauthentication/reauthentication.md) | REAUTH-001–002 |
| Authorization | [RBAC](authorization/rbac.md) | AUTHZ-001–004 |
| Administration | [Admin](administration/administration.md) | ADMIN-001–003 |
| Security | [Security controls](security/security.md) | SEC-001–006 |
| Interface contracts | [Contracts](contracts/README.md) | API-001–004 |

Each feature defines purpose, rules, failure behavior, atomicity, required acceptance cases and non-goals. Start with the specification + linked ADR, add issue scope and tests, then implement. A passed test must be linked to the actual Requirement ID in suite name or PR evidence. Do not treat a planned test as run. See [requirements](REQUIREMENTS.md), [data model](../docs/DATA_MODEL.md), [test strategy](../docs/TESTING_STRATEGY.md).
