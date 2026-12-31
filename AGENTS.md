# Repository Agent Instructions

> Template version: Engineering Playbook v1.1.0  
> The repository's approved specs, ADRs, code and tests are authoritative. Previous AI conversations are not.

## 1. Read before any task

1. `README.md` and `docs/PROJECT_CONTEXT.md` (if present)
2. `docs/ARCHITECTURE.md`, `docs/DEVELOPMENT.md` and relevant `docs/adr/`
3. The assigned GitHub Issue, acceptance criteria and relevant `specs/`
4. Existing code, tests, package manifests, migrations, Git status and active branch

Report missing required context. Do not invent enduring requirements, public contracts or security policy.

## 2. Shared engineering defaults

- TypeScript strict mode; Node.js + NestJS backend; React Web and React Native/Expo Mobile when relevant.
- PostgreSQL + Prisma for TypeScript persistence; Python + SQLAlchemy only for justified Python workloads.
- Modular monolith first. Keep domain/application logic framework-independent and testable.
- Reusable library does not imply centralized accounts, a deployed identity provider or SSO.
- Runtime validation at trust boundaries; authorization enforcement on the server.
- Commit migrations with review of data integrity, backwards compatibility and concurrency implications.
- Never commit credentials, `.env`, personal/client data or restricted company materials.
- Record real test/CI results. Never claim tests or independent reviews that were not executed.
- Respect approved specs and ADRs; propose updates rather than silently changing decisions.

## 3. Agent ownership

| Domain | Primary agent |
|---|---|
| Web frontend, React UI, forms, client data flow, Web E2E | **Codex** |
| Mobile, React Native / Expo, device UI, mobile tests | **Codex** |
| Backend API, Identity / domain core, persistence, migrations, workers | **Claude Code** |
| Shared API contract | Backend owns definition; frontend validates consumption; human approves cross-domain changes |
| Architecture / release / risk acceptance | **Human engineer**; ChatGPT may assist in design |

Do not alter another domain's implementation without explicit re-assignment and documented integration plan. One primary implementing agent per Issue and branch; parallel work uses isolated Git worktrees.

## 4. Codex execution policy (Web / Mobile)

For assigned Web/Mobile work, Codex is accountable for **Technical Spike (when warranted), Implementation, Testing and Independent Code Review**.

1. **Spike:** Delegate uncertain framework, API integration, native capability or performance questions to a scoped spike sub-agent (when supported); record hypothesis, alternatives, evidence and decision. For routine work, mark `Spike: Not required` with reason.
2. **Implementation:** Use an implementation agent/worktree. Do not silently change backend/OpenAPI/contracts, auth semantics or shared schema.
3. **Testing:** Run applicable lint, typecheck, UI/component/integration/E2E tests. Capture commands, outcomes and explicit omissions.
4. **Independent review:** Start a separate Codex reviewer sub-agent with a fresh, uninvolved context (when supported), supplied only with approved specs/ADRs, PR diff, tests and necessary repo context. The reviewer must not treat implementation rationale as proof.
5. **Findings:** Reviewer reports severity, path/line, concrete risk, verification evidence, and unresolved gaps. Review-only agent must not edit files. Implementation agent fixes; reviewer reassesses material changes.
6. **Integrate:** Confirm API contract compatibility and user-level behavior with the backend; report cross-domain blockers to human owner.

If the environment cannot provide an isolated reviewer, mark `Independent review: Not verified` and request a documented alternative (separate clean session or human review). **Do not falsely claim independent review.**

## 5. Shared workflow / approval

1. Read Issue/Spec/ADR, identify domain ownership and cross-domain dependencies.
2. Plan and Spike as needed; implement on a dedicated branch/worktree.
3. Test and produce independent same-provider sub-agent review evidence for the assigned domain.
4. Open PR with tests, reviewer findings, corrections, compatibility/migration risk, and integration status.
5. Run objective CI, contracts and applicable integration checks; address review findings.
6. **Human approval is required before merge, production deploy, release or credential rotation.** Never bypass protected `main`.

Cross-provider code review is **optional**. Same-provider reviewer separation does not eliminate correlated model bias. CI, security tests, integration checks and human accountability are additional controls, not substitutes.

## 6. Required PR handoff

```md
## Requirements
- Issue / Spec / ADR:
- Domain owner and cross-domain impact:

## Technical spike
- Required? Evidence / exemption reason:

## Implementation
- Summary and public contract or schema changes:

## Verification
- Commands actually executed and results:
- Not run / reason:
- CI and integration evidence:

## Independent review
- Reviewer sub-agent / provider / isolation method:
- Findings (severity + file/line + evidence):
- Fixes and re-review / residual risk:

## Human approval
- Pending / approved; unresolved risks:
```

## 7. Keep project-specific rules local

Do not duplicate full architecture specifications here. Use `specs/` and `docs/adr/` for project decisions. If approved documents conflict, surface the conflict to the human owner rather than guessing.
