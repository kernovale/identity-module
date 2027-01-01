# Identity Module

**A reusable identity and access management foundation for modern applications.**

A TypeScript library under [Kernovale](https://github.com/kernovale), with framework-independent identity rules, PostgreSQL persistence, Node.js security adapters and optional NestJS integration.

> **Status: Planning complete / implementation not started.**
> This documentation baseline consolidates Design Reviews 001–009 (including 007A and 007B). It defines the V1.0 target, not a claim of working software, ASVS compliance, or production readiness.

## Design goals

Reusability, modularity, security, extensibility and maintainability. Each product deploys its own Identity Module instance and identity data. Shared source packages do not imply centralized accounts, cross-product SSO or shared sessions.

## V1.0 scope

- Email/password registration, email verification (link by default; optional verification OTP), login, password reset and change.
- Google OIDC browser login, account linking/unlinking and Google-only password enrollment.
- TOTP MFA, recovery codes and restricted recovery/enrollment.
- JWT access tokens with authoritative PostgreSQL sessions, opaque rotating refresh tokens, reuse detection, logout and session management.
- Product-level RBAC, delegation, protected roles, administrative controls.
- Account lifecycle, email changes, security audit and reliable notification outbox.
- Direct TypeScript application API and optional REST adapter.
- Node.js 24 LTS; ESM; TypeScript; pnpm; PostgreSQL 18; Prisma 7 and NestJS 11 candidates (NestJS 12 if it passes) subject to compatibility verification.

V1.1 candidates: organization-scoped authorization and native Google adapter. Node.js 26 upgrade evaluation occurs **after V1.1**. Passkeys, centralized SSO and microservices are not V1.0.

## Package architecture

| Package | Responsibility |
|---|---|
| identity-core | Domain, use cases, public contracts, ports |
| identity-prisma | PostgreSQL persistence, migrations, UoW |
| identity-node | Runtime, cryptography, hashing, JWT, TOTP, OIDC, email adapters |
| identity-nestjs | Optional HTTP / DTO / guard / DI integration |

```mermaid
flowchart TB
  U[Web or Mobile] --> N[identity-nestjs]
  H[Host application and composition root] --> C[identity-core]
  H --> N
  H --> P[identity-prisma]
  H --> R[identity-node]
  N --> C
  P --> C
  R --> C
  P --> DB[(Product PostgreSQL)]
  R --> EXT[Google and Email providers]
```

Arrows between packages indicate source dependencies, not a claim that Core calls framework implementations directly.

## Start here

1. [Project context](docs/PROJECT_CONTEXT.md) — status, boundaries and next steps.
2. [Requirements and specification index](specs/README.md) — normative behavior and acceptance criteria.
3. [Architecture](docs/ARCHITECTURE.md) and [data model](docs/DATA_MODEL.md).
4. [Decision index](docs/DESIGN_DECISIONS.md) and [ADRs](docs/adr/README.md).
5. [API draft](docs/api/openapi.v1.yaml), [contracts](specs/contracts/README.md) and [error catalog](specs/contracts/error-catalog.md).
6. [Security architecture](docs/SECURITY.md), [verification matrix](docs/security/SECURITY_VERIFICATION_MATRIX.md) and [threat model](docs/security/THREAT_MODEL.md).
7. [Roadmap](docs/ROADMAP.md), [testing](docs/TESTING_STRATEGY.md), [development](docs/DEVELOPMENT.md), [release policy](docs/RELEASE_POLICY.md).
8. [Agent instructions](AGENTS.md) and [Claude instructions](CLAUDE.md).

For diagrams, see [diagram index](docs/DIAGRAMS.md). GitHub renders the Mermaid blocks in Markdown; raw source is version controlled.

## License

A license has not been selected. Do not assume permission to redistribute or publish the package. Public distribution requires a separate owner decision. Maintained by Kernovale.

- [Baseline documentation check](docs/BASELINE_VERIFICATION.md).
