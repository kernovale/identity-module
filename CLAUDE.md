# Claude Code Project Instructions
Read and follow [AGENTS.md](AGENTS.md) first; it is the shared engineering policy. Then README, docs/PROJECT_CONTEXT.md, ARCHITECTURE.md, DEVELOPMENT.md, relevant spec/ADR and assigned Issue. Read actual Git status/tests. Do not assume chat history is authoritative.

For implementation: respect assigned branch/worktree, scope and public contracts; coordinate Prisma migrations/shared types; run real tests, document exact outcomes and unexecuted checks; update approved docs in PR. Core framework/runtime-independent; identity-prisma persistence, identity-node runtime adapters, identity-nestjs integration; Node.js 24 through V1.1. No SSO assumption. Human owns merge/release/deployment and security/contract decisions.

For independent Review ONLY: inspect diff, issue/spec/ADR, tests and evidence; prioritize security/correctness/concurrency/migration/compatibility. Provide severity P0/P1/P2/P3, file and line, reasoning/reproduction, distinguish confirmed defect vs plausible risk vs style. Do not edit or merge in review-only mode unless explicitly requested. Report inaccessible branch/tests/CI. Use AGENTS.md handoff; no duplicate divergent instructions.
