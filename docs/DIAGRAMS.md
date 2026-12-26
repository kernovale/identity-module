# Diagram Index
Mermaid diagrams are editable source embedded directly in the relevant Markdown. This index lists their location; all are design views, not generated runtime evidence. Each arrow is explained by the surrounding section. GitHub Markdown rendering can vary with Mermaid version; see raw fenced syntax if a preview fails.

| Diagram | Location |
|---|---|
| Package relationship overview | [README](../README.md) |
| System context; inward package dependencies; composition root; API and worker | [Architecture](ARCHITECTURE.md) |
| Account + claims + credential ERD; email claim transitions; authentication/session ERD; RBAC/security ERD | [Data model](DATA_MODEL.md) |
| Account lifecycle state machine | [Account](../specs/account/account.md) |
| Registration, verification and multi-stage login | [Authentication](../specs/authentication/authentication.md) |
| Email change cooling + cancellation | [Email](../specs/email/email.md) |
| Google OIDC callback and linking | [OIDC](../specs/external-identity/oidc.md) |
| MFA + restricted recovery flow | [MFA](../specs/mfa/mfa.md) |
| Refresh rotation and reuse | [Session](../specs/session/session.md) |
| Reauthentication session A→B and one-time grant | [Reauth](../specs/reauthentication/reauthentication.md) |
| Effective permissions and resource ownership | [RBAC](../specs/authorization/rbac.md) |
| Layered security; trust boundaries | [Security](SECURITY.md), [Threat model](security/THREAT_MODEL.md) |
| Key lifecycle | [Key management](security/KEY_MANAGEMENT.md) |
| Host/Identity business boundary; reference deployment; outbox delivery | [Integration](INTEGRATION.md), [Deployment](DEPLOYMENT.md) |
| Milestone sequence | [Roadmap](ROADMAP.md) |
| Testing architecture | [Testing](TESTING_STRATEGY.md) |
| Multi-AI workflow and CI/review; release lifecycle | [Development](DEVELOPMENT.md), [Release](RELEASE_POLICY.md) |

## Planning and implementation status
```mermaid
flowchart LR
  A[001 to 006 Product, Domain, Auth, Session, RBAC, Security] --> B[007A Data and 007B API]
  B --> C[008 Software architecture]
  C --> D[009 Engineering strategy]
  D --> E[Specification baseline review]
  E --> F[M0 to M8 Implementation and verification]
  classDef approved fill:#dcfce7,stroke:#16a34a,color:#166534
  classDef next fill:#dbeafe,stroke:#2563eb,color:#1e40af
  class A,B,C,D approved
  class E next
```

## Reconstructed transactional view
```mermaid
flowchart TD
  O[Sensitive operation with valid proof] --> T
  subgraph T[One UoW transaction]
    A[Lock and revalidate actor / target] --> B[Mutate password or security state]
    B --> C[Update version / revoke sessions]
    C --> D[Consume grant and append security event]
    D --> E[Write encrypted notification outbox]
  end
  T --> COMMIT[Commit]
  COMMIT --> RESULT[Return safe result]
  COMMIT --> W[Worker handles notification outside transaction]
```

## Requirement delivery trace
```mermaid
flowchart TD
  DR[Design Review decision] --> ADR[ADR and feature spec]
  ADR --> R[Requirement ID and acceptance]
  R --> ISSUE[Issue scope and non-goals]
  ISSUE --> CODE[Code and automated test]
  CODE --> PR[PR CI and review evidence]
  PR --> APPROVE[Human acceptance and release gate]
```

## Session management view (UX concept from 007B)
This is a documentation example, not a delivered UI or device attestation.

| Device label | Current | Last meaningful activity | Action |
|---|---|---|---|
| Mac · Chrome | Yes | Now | Logout |
| iPhone · Mobile App | No | 2h ago | Revoke with reauthentication |
| Windows · Edge | No | Yesterday | Revoke with reauthentication |

All values illustrative; real API returns safe SessionSummary fields, not raw credentials or real device trust evidence.
