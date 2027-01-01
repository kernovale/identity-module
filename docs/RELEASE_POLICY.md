# Release Policy
V1 fixed package versions (core/prisma/node/nestjs); independent HTTP major. Development 0.x, alpha, beta, rc, stable 1.0.0. Package tags/releases operator-controlled, no auto-publish. PATCH compatible corrections, MINOR backward-compatible features, MAJOR breaking public contract. Security changes require compatibility/risk review. Node.js 24 through V1.1 (patch security updates); assess Node 26 after V1.1. License and public npm distribution require explicit decision; internal packed artifacts before; V1.0 stable tag doesn't imply public npm or production installation.

```mermaid
flowchart LR
  D[0.x Development] --> A[1.0.0-alpha]
  A --> B[1.0.0-beta]
  B --> R[1.0.0-rc]
  R --> H{All gates and owner approval?}
  H -->|Yes| S[1.0.0 stable]
  H -->|No| R
```

## Vulnerability remediation
Time to fix a known vulnerability in the packages or their dependencies: Critical 7 days, High 30 days, Medium 90 days. The release workflow, not built yet, must produce an SBOM. It must release all four packages together, also for a patch: the adapters name the exact version of `identity-core` as a peer dependency.

- **Start:** the earliest of a report reaching a maintainer, a scan showing it, or a notice to us. Record that date, also for private reports. CI scans every day.
- **End:** the fix is on `main`, and after the first release a version with it is published.
- **No upstream fix:** the same deadline applies to a mitigation or an accepted exception with an end date. An exception does not replace gate R3.
- **Severity:** the higher of the advisory and our own assessment.
- **Prisma engine binary:** `pnpm audit` does not see it. Check its release notes separately. `identity-migrate` runs only engines whose hash is pinned in `identity-prisma`; update the hashes with every Prisma upgrade.

## Release gates — all pending
| Gate | Required evidence |
|---|---|
| R1 Functional completeness | all V1 required specs and acceptance pass |
| R2 Architecture | static graph and package/export/HTTP contracts |
| R3 Security | applicable controls verified; required control no fail; no unresolved High/Critical; residual low/medium risks reviewed |
| R4 Data & migration | clean and prior-version migration, compatibility, backup/restore or roll-forward review |
| R5 Operations | KDF/performance baseline, outage/worker tests, keys/health/retention |
| R6 Reuse | reference app and real independent packaged Consumer vertical slice |
| R7 Documentation/distribution | README/API/integration/changelog, supported versions and known limits, license/public decision if applicable |
| R8 Human approval | explicit maintainer release decision and recorded evidence |

Feature DoD: scope and acceptance, normal/negative/concurrency tests, no boundary breach, migration/API review, updated docs, actual CI and review/human merge. Milestone DoD: required issues and E2E/exit evidence, no major unresolved findings, summary/retro/context. Release: above gates, no claim certification. Deployment pipeline migration order and backups staged before approval. No release/deploy/credential rotation by agent without explicit authority. Independent consumer required before stable, public release additional legal distribution decision.
