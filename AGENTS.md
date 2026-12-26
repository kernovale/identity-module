# Repository Agent Instructions
Scope: Kernovale Identity Module. Git repository, accepted ADRs and approved specs are authoritative, not AI chat history. Before code read README, docs/PROJECT_CONTEXT.md, ARCHITECTURE.md, DEVELOPMENT.md, relevant feature specs/ADRs, Issue and current Git status. Report gaps; do not invent durable requirements.

## Rules
- TypeScript strict, Node.js 24 LTS (V1.0/V1.1), ESM, pnpm, PostgreSQL, verified dependency pins. No Node major upgrade before post-V1.1 review. No frameworks/services/new infrastructure without approval.
- Core cannot import Node runtime, NestJS, Prisma or concrete adapter. identity-prisma persistence, identity-node runtime/crypto/providers, identity-nestjs HTTP/DI only. No deep imports/cycles/no DB triggers. Independent product identities, not SSO.
- Keep business rules in Core; verified principal not caller accountId, current DB checks, default deny, no JWT-only fallback. Explicit UoW; expected security failure may commit counters/revocation. External network/Argon2 outside short transactions; revalidate under lock. Secret-safe logs, no real credentials/data. Security policies cannot be weakened by convenience.
- Do not silently change schemas/contracts/authorization/credential behavior or scope. Review ADR/spec conflicts with owner; details marked candidate need validation. Human owns architecture/security decisions.
- One primary Agent per issue/branch/worktree; coordinate shared migrations, contracts, lockfile/CI. Never reset or overwrite another's edits.
- Before nontrivial change plan scope/risks, implement smallest coherent vertical slice; update tests/docs in PR. Run actual relevant commands and report exact results/unexecuted checks. Never fake coverage, benchmark, scans or green CI.
- Review-only agent does not edit unless asked. Critical/high block. No direct main push, merge, release, deploy, rotate production credentials or bypass branch protections without explicit human approval. Do not publish/license independently.

## Handoff
PR Summary; Issue + Requirement/ADR links; changed paths/interfaces and non-goals; Verification commands/results and checks not run; compatibility/security/migration risks; findings & follow-ups. Update project context at milestone. Keep this file concise; use specs for behavior and ADRs for decisions.
