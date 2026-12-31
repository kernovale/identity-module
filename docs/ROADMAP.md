# M0–M8 Implementation Roadmap
**Status:** see [project state](PROJECT_CONTEXT.md#project-state). Vertical slices combine Core, persistence, adapters and HTTP as needed. No fake completed status or date promises.

```mermaid
flowchart TD
  M0[M0 Foundation and reviewed docs] --> M1[M1 Architecture and risk spikes]
  M1 --> M2[M2 Registration and activation]
  M2 --> M3[M3 Login and sessions]
  M3 --> M4[M4 Password, MFA and reauth]
  M4 --> M5[M5 OIDC and lifecycle]
  M5 --> M6[M6 RBAC and administration]
  M6 --> M7[M7 hardening and operational readiness]
  M7 --> M8[M8 independent consumer and release]
```

| Milestone | Scope / first tasks | Exit criteria |
|---|---|---|
| M0 | Owner review baseline, package skeletons, toolchain Node 24 ESM/pnpm, adapt Playbook CI, git and test commands, issue IDs | clean clone installs/builds, real quality CI, no placeholder tests, docs and repo baseline recorded |
| M1 | SP-001–005 high-risk spikes; confirm schema migration ownership/lock order/config/DTO freeze and KDF baseline; initial ASVS mapping; plan remaining P1 spikes | evidence + accepted ADR/safe decisions, PostgreSQL real tests and packed export smoke; unresolved P0 blocks |
| M2 | ACC-001–002/AUTH-001/EMAIL-001–002 registration, pending claim, pre-hijack, verification, activation, outbox | end-to-end register→verify→active, no auto-login, safe enumeration, concurrency and email retry (SP-008 before outbox) |
| M3 | AUTH-002–004, password validation/lockout, SES-001–005, rate limit, JWT, refresh/revoke, explicit guards | valid login/refresh/logout, strict reuse detection/counters/version, DB authoritative, transport tests; do not claim admin/MFA complete until later |
| M4 | PWD-003–004, MFA-001–004, REAUTH-001–002 password reset/change, TOTP/recovery and secure rotation | reset/revoke, challenged auth/enrollment/replacement, grant tests, no bypass (SP-007 before) |
| M5 | OIDC-001–004, EMAIL-003, profile and delete, Google link/unlink, cooling worker | provider negative and real smoke plan, email collision/cancel/finalize, account lifecycle verified (SP-006 before) |
| M6 | AUTHZ-001–004, ADMIN-001–003, protected bootstrap, admin MFA and delegation, audit reads | active current permission checks, escalation/ownership and concurrency tests, trusted bootstrap only |
| M7 | All slices regression; ASVS applicability evidence, performance, backup/restore, cleanup, keys/incident; dependency/secret scans | mandatory controls and acceptance pass, no Critical/High findings, measured baseline and operational runbooks |
| M8 | Pack artifacts, separate Consumer feature, integrate/upgrade, documentation/demo, Release Review | all release gates, actual reusable integration, owner-controlled stable version; public release separate |

M3–M5 intermediate development builds must not be used as production if required capabilities not yet present; configure missing capabilities fail closed and document status. Security tests implemented with each slice; M7 is regression and hardening, not delayed protection. Add issue per coherent vertical behavior (requirements and acceptance, dependencies, non-goals, primary agent). Milestone retrospective records planned vs actual, evidence, risks, AI handoff and next 1–3 priorities. No forced calendar estimate; update context after each merge.
