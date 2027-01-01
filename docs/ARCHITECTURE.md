# Software Architecture
**Status:** design baseline. See [ADRs](adr/README.md).

## Context and deployment
Each Host embeds an Identity Runtime, routes requests through optional HTTP adapters, supplies product policies, and owns environment, secret provisioning and migrations. The module does not own product business records, resource authorization or a cross-product identity service.

```mermaid
flowchart LR
  W[Web / Native client] --> H[Product API]
  H --> I[Identity Runtime]
  H --> B[Business domain]
  I --> DB[(identity schema)]
  B --> PD[(product schema)]
  B -->|verified principal and permissions| I
  I --> G[Google OIDC]
  I --> O[(Outbox)]
  J[Worker] --> O
  J --> M[Email provider]
```

## Package boundaries
| Package | Identity dependencies | Public responsibilities |
|---|---|---|
| identity-core | none | Domain + application services, contracts, ports, factory |
| identity-prisma | core | Persistence/read adapters, SQL migration authority, UoW |
| identity-node | core | Node cryptography, JWT, HMAC/cipher, Argon2id, TOTP, OIDC, SMTP, clock/UUID |
| identity-nestjs | core | HTTP transport, guards, DTO validation, DI, error mapping |
| Host | any needed | Compose runtime, environment, lifecycle and application boundaries |

```mermaid
flowchart TB
  H[Host composition root]
  H --> P[identity-prisma]
  H --> N[identity-node]
  H --> A[identity-nestjs]
  H --> C[identity-core]
  P --> C
  N --> C
  A --> C
  subgraph CORE[Core internal layers]
    APP[Application use cases]
    DOM[Domain models and policies]
    POR[Ports]
    CON[Contracts]
    APP --> DOM
    APP --> POR
    APP --> CON
  end
```
Source dependencies point inward. No Core imports of Node, Prisma, NestJS, network SDKs or concrete adapters. No cyclic/deep internal imports; enforce via static dependency graph/lint and CI. No DDD aggregate per SQL table; use meaningful entities, value objects and pure policies. Avoid microservices, broker, event sourcing, independent CQRS DB or generic CRUD framework.

## Core layout and contracts
```
packages/identity-core/src/
  domain/{account,authentication,credential,email,mfa,session,authorization,security}/
  application/{account,authentication,password,email,external-identity,mfa,session,reauthentication,authorization,administration,audit}/
  ports/{persistence,security,providers,runtime}/
  contracts/
  configuration/
  shared/
  create-identity.ts
  index.ts
```
Application services coordinate use cases; domain validates lifecycle/invariants. Repositories and database constraints enforce cross-record and concurrent invariants. Expected domain rejection is a typed result, infrastructure/unexpected failure is an exception mapped safely by adapters. A domain rejection may require **commit** (failed counters, refresh reuse revocation); rollback only for truly failed mutation/transaction. Query read models may project data without hydrating aggregates.

## Composition and runtime
```mermaid
flowchart TD
  BOOT[Host bootstrap: validate config and secrets] --> P[Create persistence ports]
  BOOT --> R[Create runtime/security adapters]
  P --> F[createIdentity factory]
  R --> F
  F --> I[Identity facade]
  I --> N[NestJS register or registerAsync]
  I --> H[Product TypeScript consumers]
  I --> W[Explicit background tasks]
```

IdentityNestModule registers an already composed runtime; it does not create Prisma or Argon2 internally. NestJS reference uses explicit Public / Authenticated / RequirePermissions policies and denies missing metadata; no RBAC bypass if disabled. VerifiedPrincipal is derived from real server verification; branding is not a security boundary. Core rechecks permissions/ownership and sensitive grants. Runtime controls lifecycle, not import side effects.

## Persistence and transactions
- Dedicated identity schema; product schema/own migration history separate. Host pipeline orchestrates migration, no triggers, no startup migrations.
- Read committed plus explicit deterministic row locks and constraints; short UoW; external network and expensive KDF outside. Security-sensitive mutations revalidate actor, credential/version, grant and target under lock. State and audit/outbox committed together. Release raw credentials only after commit; signing failures must not expose uncommitted credentials.
- Queries use primary authoritative PostgreSQL. No JWT-only fallback; no local cache for access/permissions in V1.0. Infrastructure unavailable is 503. Product domain mutation is outside the identity transaction unless separately designed.
- Account locks first (stable ID order); then dependent credential/challenge/session/refresh rows. Authorization administration serializes catalog and role mutation via agreed gate and rechecks permissions. Exact lock sequence and native SQL validated in SP-003.
- Domain event is an internal business fact; security event append-only normal API; outbox is durable side effect. No delivery via in-memory event bus for necessary security state.

## API and worker
```mermaid
flowchart TB
  A[Client] --> X[HTTPS reverse proxy]
  X --> API[Host API process]
  API --> DB[(PostgreSQL primary)]
  W[Worker process] --> DB
  W --> E[SMTP / Email]
  API --> G[Google OIDC]
  K[Deployment-managed keys] --> API
  K --> W
```
Local combined API/worker permitted; production separate processes; worker explicit start/runOnce/stop. DB claim leases and retries, at least once. No external broker or trigger. No Redis as required dependency.

## Technology and build
Node.js 24 LTS only supported V1.0/V1.1; upgrade review after V1.1, security patches ongoing. ESM only; TypeScript strict incl. noUncheckedIndexedAccess/exactOptionalPropertyTypes; pnpm workspaces, tsc, ESLint/Prettier, Vitest. PostgreSQL 18 reference, Prisma 7 + pg adapter, NestJS 11 + Express reference candidates (NestJS 12 if it passes the SP-001 checks before M2), all exact compatible versions pinned after spikes. Prefer node:crypto (including Argon2id, Node.js 24.7.0 or later), jose, openid-client, otpauth, nodemailer. Review maintenance, security, licensing and real runtime compatibility. No unapproved dependency or framework change.

## Configuration
Typed immutable policy injected by Host; no process.env in Core. Validate required providers, policy range, keys and catalog at startup, refuse unsafe configuration. Same policy/keyring across replicas and workers. Separate secret/key providers; no raw secrets in log/config dumps. Do not silently disable existing MFA, revive revoked sessions, or extend issued deadlines. Prohibit arbitrary runtime policy changes via HTTP. Runtime owns its resources and clean shutdown; migration credentials distinct from runtime.

Read [data model](DATA_MODEL.md), [security architecture](SECURITY.md), [integration](INTEGRATION.md), [deployment](DEPLOYMENT.md) and [application contract](../specs/contracts/application-contract.md).
