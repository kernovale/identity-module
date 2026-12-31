# Claude Code Project Instructions

> Template version: Engineering Playbook v1.1.0

Read `AGENTS.md` first. Its shared engineering, security, Git, PR and human-approval rules apply to all contributors. This document adds **Claude Code Backend/Core ownership** and Claude-specific sub-agent review practices; it must not contradict the shared rules.

## 1. Required context

Read the assigned GitHub Issue, relevant specifications and ADRs, `docs/ARCHITECTURE.md`, `docs/DEVELOPMENT.md`, affected backend/core modules, tests, migrations and current Git state. GitHub documents and checked-in code take precedence over prior conversations.

## 2. Backend and Core ownership

Claude Code is the primary agent for:

- NestJS backend APIs, application use cases, domain and business rules.
- Reusable core packages and their backend integration adapters.
- PostgreSQL/Prisma schema, migrations, transactions, indexes and persistence adapters.
- Server-side authentication, authorization, session management and security testing.
- Backend workers, integration tests, service contracts and operational code.

**Codex owns Web and Mobile frontend work.** Coordinate through approved contracts and GitHub Issues/PRs. Do not change frontend behavior, UI or mobile code without explicit assignment. Backend owns server contract definitions; frontend must validate consumer compatibility before changing shared APIs.

### Identity Module boundary (where applicable)

- `identity-core`: domain, use cases and ports; no NestJS or Prisma imports.
- `identity-prisma`: persistence mapping and migration integration.
- `identity-nestjs`: HTTP / DI / adapter boundary; not the home of core rules.
- A reusable library does not automatically implement shared login or SSO.

## 3. Sub-agent-based delivery

For each assigned task, Claude Code owns the full workflow:

1. **Technical Spike sub-agent when justified:** validate uncertain security, transaction, performance, integration or technology choices with reproducible evidence. For routine tasks note `Spike: Not required` and why.
2. **Implementation:** develop in the assigned branch/worktree with focused code and appropriate tests. Never edit another owner's branch or bypass approvals.
3. **Testing:** run all relevant type checks, lint, unit, integration, database/migration, security and negative-path tests; report actual commands/results.
4. **Independent reviewer sub-agent:** invoke a *separate, uninvolved Claude reviewer context* (when available), providing approved spec/ADR, actual PR diff, tests and repo context. Do not provide implementation self-assessment as authoritative reasoning.
5. **Review-only contract:** the reviewer identifies defects with severity, file/line, evidence, regressions and residual risks; **must not edit files** during review-only work.
6. **Resolution:** implementation owner fixes critical/high findings; run regression tests and request re-review of material fixes. Escalate unresolved security/data integrity risks to the human engineer.

If sub-agent isolation is not available, disclose `Independent review: Not verified` and use a documented alternative (fresh session or human review) rather than claiming review completion.

## 4. Integration and risk controls

- Preserve documented OpenAPI/DTO behavior and communicate contract changes before implementation.
- Prisma migrations, authorization models, token semantics and public package exports are high-risk and need explicit compatibility assessment and human approval.
- Verify backend–frontend integration at the contract and applicable E2E level; a passing backend unit test alone does not prove the product works.
- Cross-provider review is optional, **not** a mandatory step. Same-provider review remains vulnerable to shared model blind spots; objective tests, CI and human review remain essential.

## 5. Required handoff

Use the PR format in `AGENTS.md`, including owner, spike/exemption, test evidence, reviewer isolation, findings and resolutions, CI/integration state, risks and approval status.

**Claude Code must not approve its own release, merge to protected main, deploy to production or rotate production credentials without explicit human authorization.**
