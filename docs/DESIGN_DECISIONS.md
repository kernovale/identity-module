# Design Decision Index

Accepted review topics summarized into a repository baseline; not a verbatim archive. Reviews 001–008 were individually confirmed; the owner accepted the planning maturity and requested consolidation after Review 009 (treated here as approval of its overall engineering direction). Older detailed prose is reconstructed from available summaries. Candidate implementation details and unresolved exact wording remain subject to owner review, not new approved policy.

## Superseding decisions
- 002 email OTP question resolved 003: ownership only, not MFA fallback.
- 004 session architecture extended 007B: reauthentication replaces session while preserving deadlines and issues scoped one-use grant.
- Initial three packages superseded by 008 four packages including identity-node.
- 007B complete native Google adapter deferred V1.1 candidate.
- 008 user supplement and 009: Node 24 through V1.1, review Node 26 after V1.1; patch maintenance continues.
- M1 decisions of 2027-01-01 ([list](technical-spikes/M1-REPORT.md#maintainer-decisions)): ES256 replaces RS256, one grant for TOTP setup, and a sliding password failure window, among others.
- M2 decisions of 2027-01-01 ([list](milestones/M2-CHECKPOINT-A.md)): email codes are sent with the address instead of a token, the 60-second email interval counts from the accepted request, and default roles carry a mark, among others.
- 009 introduces engineering gates; package release not license/public approval.

## Design Review 001
| Decision ID | Topic | Consolidated outcome | Spec |
|---|---|---|---|
| DR-001-01 | Product Positioning | Reusable identity library for Kernovale; security and product isolation | [README.md](../README.md) |
| DR-001-02 | Deployment | Embedded library per product, host owns deployment; no centralized IdP | [ARCHITECTURE.md](ARCHITECTURE.md) |
| DR-001-03 | Account Isolation | Separate product accounts, DB and tokens; no SSO | [core.md](../specs/identity-core/core.md) |
| DR-001-04 | Domain Identifier | Account ID is stable external reference | [account.md](../specs/account/account.md) |
| DR-001-05 | User Profile | Minimal identity profile; product profile outside | [account.md](../specs/account/account.md) |
| DR-001-06 | Core Architecture | Framework-independent Domain/Application/Ports | [ARCHITECTURE.md](ARCHITECTURE.md) |
| DR-001-07 | Authentication | Email/password, Google and MFA incremental V1 | [authentication.md](../specs/authentication/authentication.md) |
| DR-001-08 | Authorization | Product-level RBAC | [rbac.md](../specs/authorization/rbac.md) |
| DR-001-09 | Resource Authorization | Host owns business-resource ownership | [rbac.md](../specs/authorization/rbac.md) |
| DR-001-10 | Organization | Optional scoped organization extension after V1.0 | [rbac.md](../specs/authorization/rbac.md) |
| DR-001-11 | Version Scope | V1 base identity; defer organization and later methods | [REQUIREMENTS.md](../specs/REQUIREMENTS.md) |
| DR-001-12 | Specification | Specification-first with ADR, tests and acceptance | [README.md](../specs/README.md) |

## Design Review 002
| Decision ID | Topic | Consolidated outcome | Spec |
|---|---|---|---|
| DR-002-01 | Account ID | App UUID v4; immutable, no email ID | [account.md](../specs/account/account.md) |
| DR-002-02 | Email Management | Single primary claim; original display and uppercase normalized; no backup | [email.md](../specs/email/email.md) |
| DR-002-03 | Account Lifecycle | Pending/active/suspended/deleted; lockout independent | [account.md](../specs/account/account.md) |
| DR-002-04 | Authentication Lockout | Temporary progressive lockout, separate factors | [password.md](../specs/password/password.md) |
| DR-002-05 | Account Deletion | Soft tombstone, release claim, trusted purge, no product cascade | [account.md](../specs/account/account.md) |
| DR-002-06 | External Identity | Unique issuer+subject and one Google per account | [oidc.md](../specs/external-identity/oidc.md) |
| DR-002-07 | Password Credential | Separate Argon2id credential; safe reset/set/change | [password.md](../specs/password/password.md) |
| DR-002-08 | MFA Authenticator | Active TOTP V1, pending replacement; email OTP question resolved 003 | [mfa.md](../specs/mfa/mfa.md) |
| DR-002-09 | Authentication Challenge | Restricted purpose-bound stage, not normal session | [authentication.md](../specs/authentication/authentication.md) |
| DR-002-10 | Email Change Request | New email verification, 24h cooling and old-email notice | [email.md](../specs/email/email.md) |
| DR-002-11 | Session & Refresh Token | JWT + authoritative server session, strict rotation | [session.md](../specs/session/session.md) |
| DR-002-12 | RBAC & Security Audit | Separate role relationships and security event store | [rbac.md](../specs/authorization/rbac.md) |

## Design Review 003
| Decision ID | Topic | Consolidated outcome | Spec |
|---|---|---|---|
| DR-003-01 | Email OTP | Optional email ownership verification only; not MFA fallback | [email.md](../specs/email/email.md) |
| DR-003-02 | MFA Policy | DISABLED/OPTIONAL/REQUIRED; explicit Host choice; enrolled factor still enforced; admin local TOTP | [mfa.md](../specs/mfa/mfa.md) |
| DR-003-03 | Authentication Configuration | Independent registration/login methods; host config | [core.md](../specs/identity-core/core.md) |
| DR-003-04 | Password Policy | 15–128, NFC, no composition, local blocklist, Argon2id | [password.md](../specs/password/password.md) |
| DR-003-05 | Registration & Email Verification | Generic requests; verify in 1h, pending 24h; pre-hijack safety | [authentication.md](../specs/authentication/authentication.md) |
| DR-003-06 | Password Reset | 30m, no auto login, revoke sessions, no MFA bypass | [password.md](../specs/password/password.md) |
| DR-003-07 | Google OIDC | Bound transaction, verified provider subject, no silent email linking | [oidc.md](../specs/external-identity/oidc.md) |
| DR-003-08 | Google Linking / Unlinking | Existing/new proof, preserve primary login, revoke/notify | [oidc.md](../specs/external-identity/oidc.md) |
| DR-003-09 | TOTP Configuration | 6 digits, 30s, ±1, atomic replay check | [mfa.md](../specs/mfa/mfa.md) |
| DR-003-10 | Recovery Codes | 10 ×128b, once, restricted recovery; no email-only reset | [mfa.md](../specs/mfa/mfa.md) |
| DR-003-11 | Email Change | Verify new address, cooling, old address cancel, atomic swap | [email.md](../specs/email/email.md) |
| DR-003-12 | Re-authentication | 5m purpose/target/session one-use; 007B adds session rotation | [reauthentication.md](../specs/reauthentication/reauthentication.md) |
| DR-003-13 | Default Policies | Explicit safe configurable defaults | [SECURITY.md](SECURITY.md) |

## Design Review 004
| Decision ID | Topic | Consolidated outcome | Spec |
|---|---|---|---|
| DR-004-01 | Session Architecture | Hybrid JWT + PostgreSQL primary check every protected request | [session.md](../specs/session/session.md) |
| DR-004-02 | Session Lifecycle | Authoritative state/revocation; no resurrection | [session.md](../specs/session/session.md) |
| DR-004-03 | Session Timeout | 5m access, 30m idle, 24h absolute defaults | [session.md](../specs/session/session.md) |
| DR-004-04 | Idle Activity | Meaningful authorized business activity only | [session.md](../specs/session/session.md) |
| DR-004-05 | JWT Claims & Signing | ES256, typ/kid, sub/sid/iss/aud/jti/iat/exp; no PII/roles | [session.md](../specs/session/session.md) |
| DR-004-06 | Refresh Token | Opaque 256b, SHA-256, one family/session | [session.md](../specs/session/session.md) |
| DR-004-07 | Reuse Detection | Strict rotate; reused consumed token revokes family, no grace | [session.md](../specs/session/session.md) |
| DR-004-08 | Client Concurrency | Single flight; uncertain reply no old-token retry | [INTEGRATION.md](INTEGRATION.md) |
| DR-004-09 | Transaction Consistency | Atomic consumption, current-state revalidation | [DATA_MODEL.md](DATA_MODEL.md) |
| DR-004-10 | Account Security Version | Sensitive changes bump version; role changes not epoch | [session.md](../specs/session/session.md) |
| DR-004-11 | Session Revocation | Commit before next check denial; no in-flight guarantee | [session.md](../specs/session/session.md) |
| DR-004-12 | Multi-session Management | List/current/logout/other revoke/logout-all with grant as required | [session.md](../specs/session/session.md) |
| DR-004-13 | Web / Mobile Integration | BFF preferred, SPA cookie, mobile secure storage | [http-api-contract.md](../specs/contracts/http-api-contract.md) |
| DR-004-14 | Retention & Cleanup | Expired temp +24h, terminal family +30d, audit90d/log30d/outbox7d | [DATA_MODEL.md](DATA_MODEL.md) |
| DR-004-15 | Infrastructure | Primary PG, fail closed, no cache fallback | [ARCHITECTURE.md](ARCHITECTURE.md) |

## Design Review 005
| Decision ID | Topic | Consolidated outcome | Spec |
|---|---|---|---|
| DR-005-01 | Authorization Model | Flat union RBAC, default deny, no direct grants | [rbac.md](../specs/authorization/rbac.md) |
| DR-005-02 | Permission Catalog | Code-owned product catalog; identity.* reserved | [rbac.md](../specs/authorization/rbac.md) |
| DR-005-03 | Naming Convention | lowercase dotted permission; UPPER_SNAKE_CASE role | [rbac.md](../specs/authorization/rbac.md) |
| DR-005-04 | Role Types | Deployment system and runtime custom | [rbac.md](../specs/authorization/rbac.md) |
| DR-005-05 | Protected Role | Trusted deployment-managed; no runtime mutation | [rbac.md](../specs/authorization/rbac.md) |
| DR-005-06 | Default Role | Optional low-privilege role at activation | [rbac.md](../specs/authorization/rbac.md) |
| DR-005-07 | Self-service Authorization | Verified self ownership, not role permission | [account.md](../specs/account/account.md) |
| DR-005-08 | Identity Administration | Explicit admin catalog; no secret/reset/impersonation/purge | [administration.md](../specs/administration/administration.md) |
| DR-005-09 | Delegation Policy | Use separate from grants; actor/target/diff recheck | [rbac.md](../specs/authorization/rbac.md) |
| DR-005-10 | Administrator Bootstrap | Trusted operator/CLI not first registrant | [administration.md](../specs/administration/administration.md) |
| DR-005-11 | Administrator MFA | Active local TOTP + reauth for mutations | [administration.md](../specs/administration/administration.md) |
| DR-005-12 | Application Interfaces | Verified principal + hasPermission/All/Any | [application-contract.md](../specs/contracts/application-contract.md) |
| DR-005-13 | Authorization Consistency | Current primary DB checks and deny empty/unknown | [rbac.md](../specs/authorization/rbac.md) |
| DR-005-14 | Organization Extension | Optional V1.1 invited scoped membership | [rbac.md](../specs/authorization/rbac.md) |
| DR-005-15 | Lifecycle & Audit | Retire codes, append audit, atomic mutation | [DATA_MODEL.md](DATA_MODEL.md) |

## Design Review 006
| Decision ID | Topic | Consolidated outcome | Spec |
|---|---|---|---|
| DR-006-01 | Security Architecture | Layered fail closed; Host boundaries | [SECURITY.md](SECURITY.md) |
| DR-006-02 | Threat Modeling | STRIDE and risk control mapping | [THREAT_MODEL.md](security/THREAT_MODEL.md) |
| DR-006-03 | Argon2id | 64 MiB, t3, p4, salt128/output256 and benchmark | [password.md](../specs/password/password.md) |
| DR-006-04 | Hashing Resource Protection | Bounded per-process KDF + shared rate limits | [security.md](../specs/security/security.md) |
| DR-006-05 | Password Lockout | 5 in any 15m (sliding), progressive 1/2/4/8/15m; no extend | [password.md](../specs/password/password.md) |
| DR-006-06 | Rate Limiting | Atomic PG buckets; IP/recipient/account/session/global | [security.md](../specs/security/security.md) |
| DR-006-07 | Cryptographic Standard | CSPRNG, ES256, HMAC, SHA-256, AES-GCM | [security.md](../specs/security/security.md) |
| DR-006-08 | Key Separation | Keys separated by use, environment, product | [KEY_MANAGEMENT.md](security/KEY_MANAGEMENT.md) |
| DR-006-09 | Key Lifecycle | Versioned active/overlap/retire/revoke keys; controlled rotation | [KEY_MANAGEMENT.md](security/KEY_MANAGEMENT.md) |
| DR-006-10 | Security Action Token | Purpose/version/target/expiry/single-use | [security.md](../specs/security/security.md) |
| DR-006-11 | HTTP Security | CSRF, cookies, no-store, safe GET and validation | [http-api-contract.md](../specs/contracts/http-api-contract.md) |
| DR-006-12 | Security Audit | Sanitized append-only normal API and notifications | [security.md](../specs/security/security.md) |
| DR-006-13 | Transactional Outbox | Encrypted payload + lease/retry; at least once | [DEPLOYMENT.md](DEPLOYMENT.md) |
| DR-006-14 | Fail Closed & Policy | 503 indispensable infrastructure; no fallback; default deny | [security.md](../specs/security/security.md) |
| DR-006-15 | Security Verification | ASVS v5.0 L2 applicable controls; actual tests/review | [SECURITY_VERIFICATION_MATRIX.md](security/SECURITY_VERIFICATION_MATRIX.md) |

## Design Review 007A
| Decision ID | Topic | Consolidated outcome | Spec |
|---|---|---|---|
| DR-007A-01 | Database Architecture | PG18 reference identity schema per product; no triggers | [DATA_MODEL.md](DATA_MODEL.md) |
| DR-007A-02 | Database Conventions | UUIDv4, snake_case, UTC, constraints, deterministic collation | [DATA_MODEL.md](DATA_MODEL.md) |
| DR-007A-03 | Table Structure | 22 logical tables, separate groups | [DATA_MODEL.md](DATA_MODEL.md) |
| DR-007A-04 | Email Claim Registry | Single global normalized claim, one current/reserved/account | [DATA_MODEL.md](DATA_MODEL.md) |
| DR-007A-05 | Email Normalization & Lifecycle | Original + uppercase/IDNA normalization; atomic lifecycle | [email.md](../specs/email/email.md) |
| DR-007A-06 | Credential Persistence | PHC hash, unique provider subject, no provider tokens | [DATA_MODEL.md](DATA_MODEL.md) |
| DR-007A-07 | MFA & Recovery Persistence | Encrypted factor, active/pending unique; keyed codes once | [DATA_MODEL.md](DATA_MODEL.md) |
| DR-007A-08 | Authentication Workflow Persistence | Typed challenge, OIDC, action token and reauth grant records | [DATA_MODEL.md](DATA_MODEL.md) |
| DR-007A-09 | Session & Refresh Token Persistence | Session authoritative, digest history, successor uniqueness | [DATA_MODEL.md](DATA_MODEL.md) |
| DR-007A-10 | Authorization Persistence | Role/catalog/assignments, no direct grants | [DATA_MODEL.md](DATA_MODEL.md) |
| DR-007A-11 | Security & Infrastructure Persistence | Lockout/buckets/audit/encrypted outbox | [DATA_MODEL.md](DATA_MODEL.md) |
| DR-007A-12 | Transaction Design | Read committed, locks, atomic native SQL constraints | [DATA_MODEL.md](DATA_MODEL.md) |
| DR-007A-13 | Deletion & Retention | Soft delete, no product cascade, retention windows | [DATA_MODEL.md](DATA_MODEL.md) |
| DR-007A-14 | Prisma & Migration | SQL authority, host controls execution, spike isolation | [README.md](technical-spikes/README.md) |
| DR-007A-15 | Database Verification | Real concurrency, migration and constraint tests | [TESTING_STRATEGY.md](TESTING_STRATEGY.md) |

## Design Review 007B
| Decision ID | Topic | Consolidated outcome | Spec |
|---|---|---|---|
| DR-007B-01 | Application Contract Architecture | TypeScript + optional HTTP share application use cases | [application-contract.md](../specs/contracts/application-contract.md) |
| DR-007B-02 | TypeScript Public API | Domain oriented facade and ports, no Prisma exposure | [application-contract.md](../specs/contracts/application-contract.md) |
| DR-007B-03 | API Structure & Versioning | REST + commands, /api/v1/identity reference, camelCase | [http-api-contract.md](../specs/contracts/http-api-contract.md) |
| DR-007B-04 | Authentication Result & Challenge | Discriminated union, restricted context | [authentication.md](../specs/authentication/authentication.md) |
| DR-007B-05 | Registration & Password Authentication | Generic 202 accepted and enumeration protection | [authentication.md](../specs/authentication/authentication.md) |
| DR-007B-06 | Google OIDC API | Browser core/reference V1; complete native adapter V1.1 candidate | [oidc.md](../specs/external-identity/oidc.md) |
| DR-007B-07 | MFA & Recovery API | Separate restricted challenges and authenticated management | [mfa.md](../specs/mfa/mfa.md) |
| DR-007B-08 | Session Management API | Current/list/refresh/logout/logout-all/revoke | [session.md](../specs/session/session.md) |
| DR-007B-09 | Account Self-service API | Minimal projections and explicit allowed inputs | [account.md](../specs/account/account.md) |
| DR-007B-10 | RBAC & Administration API | Protected roles/delegation and scoped admin | [administration.md](../specs/administration/administration.md) |
| DR-007B-11 | Reauthentication & Session Rotation | Replace session, preserve deadlines; 5m bound grant | [reauthentication.md](../specs/reauthentication/reauthentication.md) |
| DR-007B-12 | Web / Mobile Transport | Server-selected BFF/cookie/native, no token URL | [http-api-contract.md](../specs/contracts/http-api-contract.md) |
| DR-007B-13 | API Response & Error Contract | RFC 9457, stable codes, distinguish 401/403/503 | [error-catalog.md](../specs/contracts/error-catalog.md) |
| DR-007B-14 | Pagination & Data Exposure | Opaque cursor20/max100, allowlists/projection | [administration.md](../specs/administration/administration.md) |
| DR-007B-15 | API Specification & Compatibility | OpenAPI3.1, stable contracts and compatibility tests | [compatibility-policy.md](../specs/contracts/compatibility-policy.md) |

## Design Review 008
| Decision ID | Topic | Consolidated outcome | Spec |
|---|---|---|---|
| DR-008-01 | Package Structure | Add identity-node to core/prisma/nestjs | [ARCHITECTURE.md](ARCHITECTURE.md) |
| DR-008-02 | Architectural Style | Pragmatic modular hexagonal/clean; no broker/microservices | [ARCHITECTURE.md](ARCHITECTURE.md) |
| DR-008-03 | Dependency Boundaries | Inward only, no cycles/deep imports; CI enforce | [ARCHITECTURE.md](ARCHITECTURE.md) |
| DR-008-04 | Core Layer Organization | Domain/Application/Ports/Contracts/Shared | [ARCHITECTURE.md](ARCHITECTURE.md) |
| DR-008-05 | Application Use Case Design | Typed Result for expected failures; operational exception | [application-contract.md](../specs/contracts/application-contract.md) |
| DR-008-06 | Repository & Ports | Use-case-oriented persistence not generic CRUD | [DATA_MODEL.md](DATA_MODEL.md) |
| DR-008-07 | Unit of Work & Transactions | Explicit UoW; expected failure may commit audit/counters | [ARCHITECTURE.md](ARCHITECTURE.md) |
| DR-008-08 | Configuration Architecture | Host-managed typed validated policies and keys | [core.md](../specs/identity-core/core.md) |
| DR-008-09 | Node Infrastructure Adapters | Crypto/KDF/JWT/TOTP/OIDC/mail/clock/UUID | [ARCHITECTURE.md](ARCHITECTURE.md) |
| DR-008-10 | Prisma & Migration Ownership | Identity schema/migrations, Host execution, validation spike | [DEPLOYMENT.md](DEPLOYMENT.md) |
| DR-008-11 | Composition Root & NestJS | createIdentity + register/registerAsync; optional HTTP | [ARCHITECTURE.md](ARCHITECTURE.md) |
| DR-008-12 | Domain Events & Outbox | Light domain events, durable PG outbox only | [DEPLOYMENT.md](DEPLOYMENT.md) |
| DR-008-13 | Background Workers | API/worker separate in production, leases/retries | [DEPLOYMENT.md](DEPLOYMENT.md) |
| DR-008-14 | Technology Selection | Node 24 LTS, ESM/pnpm, Prisma7/Nest12/PG18; Node26 after V1.1 | [ARCHITECTURE.md](ARCHITECTURE.md) |
| DR-008-15 | Repository & Coding Standards | Strict TS, English docs, naming, Workspaces | [DEVELOPMENT.md](DEVELOPMENT.md) |

## Design Review 009
| Decision ID | Topic | Consolidated outcome | Spec |
|---|---|---|---|
| DR-009-01 | V1.0 Scope Baseline | Freeze V1.0 scope; change control; Node24 through V1.1 | [PROJECT_CONTEXT.md](PROJECT_CONTEXT.md) |
| DR-009-02 | Implementation Roadmap | M0–M8 vertical slices and exit criteria | [ROADMAP.md](ROADMAP.md) |
| DR-009-03 | Technical Spikes | P0 risk validation before implementation, P1 before slice | [README.md](technical-spikes/README.md) |
| DR-009-04 | Specification & Traceability | Stable requirement IDs, issue/test/PR evidence | [README.md](../specs/README.md) |
| DR-009-05 | Automated Testing | Five test types, initial core85% line/80% branch, all critical controls mapped | [TESTING_STRATEGY.md](TESTING_STRATEGY.md) |
| DR-009-06 | Security Verification | ASVS mapping and no unresolved Critical/High gate | [SECURITY_VERIFICATION_MATRIX.md](security/SECURITY_VERIFICATION_MATRIX.md) |
| DR-009-07 | Performance & Reliability | Benchmark first, no fabricated SLA | [TESTING_STRATEGY.md](TESTING_STRATEGY.md) |
| DR-009-08 | CI/CD Pipeline | Adapt actual Playbook CI, verify jobs before requiring | [DEVELOPMENT.md](DEVELOPMENT.md) |
| DR-009-09 | Git & Pull Request Strategy | GitHub Flow, squash, conventional commits, human merge | [DEVELOPMENT.md](DEVELOPMENT.md) |
| DR-009-10 | AI-assisted Development | One primary Agent/Issue + independent review/worktree ownership | [AGENTS.md](../AGENTS.md) |
| DR-009-11 | Migration & Operational Readiness | Reference deployment, backup/restore, key/incident runbooks | [DEPLOYMENT.md](DEPLOYMENT.md) |
| DR-009-12 | Versioning & Release Lifecycle | Fixed versions, SemVer, alpha/beta/RC, public approval separate | [RELEASE_POLICY.md](RELEASE_POLICY.md) |
| DR-009-13 | Independent Consumer Validation | Independent actual product slice; Goal Tracking preferred | [INTEGRATION.md](INTEGRATION.md) |
| DR-009-14 | Definition of Done | Feature/milestone/release gates, R1–R8 | [RELEASE_POLICY.md](RELEASE_POLICY.md) |
| DR-009-15 | Specification Consolidation | Repository docs, decisions, diagrams, specs and roadmap | [PROJECT_CONTEXT.md](PROJECT_CONTEXT.md) |

Total review topics indexed: **142**. These are topic IDs, distinct from functional requirement IDs. See [ADR register](adr/README.md) and [open validation items](technical-spikes/README.md).
