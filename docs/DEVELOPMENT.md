# Development and Repository Governance
Adapt existing Kernovale Engineering Playbook, Repository Security Baseline (B0+B1+B2) and ci.template.yml. No repo settings confirmed or changed by this package. Initial Node 24 LTS, pnpm 12 (exact version in `packageManager`, see [SP-001](technical-spikes/SP-001.md)) aligned with lockfile + CI toolchain; patches maintained, no major runtime upgrade before post-V1.1 review.

## Intended layout
```
identity-module/
  .github/{workflows,ISSUE_TEMPLATE,pull_request_template.md}
  packages/{identity-core,identity-prisma,identity-node,identity-nestjs}
  examples/nestjs-api/
  tests/{integration,security,contract,e2e,fixtures}
  docs/
  specs/
  scripts/
  compose.yaml
  pnpm-workspace.yaml
  pnpm-lock.yaml
  tsconfig.base.json
  eslint.config.js
  package.json
  .env.example
  AGENTS.md
  CLAUDE.md
  README.md
  SECURITY.md
```
Available now at the root: `pnpm typecheck`, `pnpm lint` (ESLint and package boundaries), `pnpm test`, `pnpm build`, and `pnpm test:database`, which needs `IDENTITY_TEST_ADMIN_URL`: a superuser of a disposable local PostgreSQL 18. `pnpm test:database` also runs `tests/database/`, which joins Core, PostgreSQL, the mail worker and a local SMTP server; it starts the built packages and the example application, so run `pnpm build` first. `tests/contract/` compares real HTTP answers with the OpenAPI file. With the same database, `pnpm test:packed` installs the packed packages in a temporary Host (needs the npm registry) and updates a database that the code of M2 filled (needs the whole Git history, because it builds the merge commit of M2). `pnpm test:browser` runs the built example in Chromium and WebKit over local HTTPS; install both once with `pnpm exec playwright install chromium-headless-shell webkit`. `pnpm measure:timing` measures answer times; run that one alone. The SMTP tests need `openssl` for a certificate. Unit tests of a package live in `packages/<name>/test/`, outside `src`, so that shipped code never sees test libraries. Root target scripts after implementation: pnpm install --frozen-lockfile; pnpm lint; pnpm typecheck; pnpm build; pnpm test:unit/integration/contract/security/e2e; pnpm db:generate; pnpm db:migrate. Do not run against production, do not fake scripts.

Naming: PascalCase types/classes, camelCase functions/HTTP JSON, snake_case SQL, kebab-case files/dirs/pkg, UPPER_SNAKE_CASE role/error/constant, dot lowercase permission. Strict TS, no unsafe any without rationale; named public exports, ESM, no deep imports. English docs/code/commit/PR; planning in Traditional Chinese. No unrelated refactors/dependency introduction.

## CI and repository protection
CI on PR/main: real quality, DB migrations + integration, contract, security and E2E; use Playbook template with validated exact versions, actual package scripts and PostgreSQL service. Separate security scanning schedule and owner-controlled release workflow. Pin third-party Actions full commit SHA verified upstream, readonly permissions, frozen lockfile, no credentials for untrusted PR, do not use pull_request_target to execute untrusted checkout. CI scripts get configured before required checks; no fake green jobs. Dependency/security updates, secret scanning/CodeQL/Dependabot where plan supports; otherwise document limitation and approved alternatives, do not force public visibility. Owner checks GitHub B0/B1/B2 including 2FA, minimal access, git history secrets, branch protection/no force push/deletion/PR+checks+conversation, linear history optional, no bot bypass. Solo required formal approvals may be 0 to avoid impossible self-approval; maintainer explicitly reviews and merges. Never imply actual GitHub settings verified.

## Git and multi-AI workflow
Simple GitHub Flow, main protected, feat/fix/docs branch with issue ID, Conventional Commit, squash merge. One Issue/primary Agent, independent review agent (review-only no edits), separate worktrees for non-overlapping tasks; designate owner of shared schema/migrations/contracts/config before parallel work. Human architecture/security decisions/approval/merge/release. Issue scope, non-goals, constraints, requirements, acceptance & dependency; PR includes real commands/results, untested checks, risks, follow-ups. P0/P1 findings block; P2 fix or accepted mitigation; P3 follow-up, distinguish confirmed vs plausible/style.

```mermaid
flowchart TD
  S[Approved spec / ADR] --> I[GitHub Issue]
  I --> A[Primary Codex or Claude Code on worktree]
  A --> P[PR with tests and evidence]
  P --> R[Other agent independent review]
  P --> CI[CI quality + security]
  R --> H[Maintainer review]
  CI --> H
  H -->|Approved| M[Squash merge]
  H -->|Findings| A
  M --> C[Update project context and retrospective]
```
No production credentials or proprietary data in repo, examples or agents. Report conflict with approved requirements; no silent spec rewrite. Retrospective at milestone (planned/actual, evidence, findings, agent handoff, rework, next 1–3 actions).
