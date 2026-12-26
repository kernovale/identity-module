# Architecture Decision Records
Accepted design direction (Reviews 001–009); individual physical details remain candidate until the stated verification. ADRs summarize rather than invent individual prior wording. A change supersedes records via explicit review.

| ADR | Decision |
|---|---|
| [0001](0001-embedded-identity.md) | Embedded independent identity |
| [0002](0002-package-boundaries.md) | Four packages, dependency direction and composition |
| [0003](0003-account-email-credentials.md) | Account lifecycle and unified email claims |
| [0004](0004-authentication-mfa-oidc.md) | Authentication methods, bounded challenges |
| [0005](0005-hybrid-sessions.md) | Hybrid state and strict refresh |
| [0006](0006-reauthentication.md) | Session rotation and scoped grant |
| [0007](0007-authorization.md) | RBAC, delegation and protected roles |
| [0008](0008-persistence-and-outbox.md) | PostgreSQL UoW/migrations and worker |
| [0009](0009-api-transport-contract.md) | Public contracts and transport |
| [0010](0010-runtime-and-release.md) | Node 24 and delivery baseline |

See [full decision index](../DESIGN_DECISIONS.md).
