# Project Context
**Baseline:** V1.0 design, consolidated 2026-12-26 (Asia/Taipei). **Status:** M0 to M2 merged, M3 in progress: password login, access tokens, refresh, logout and session lists exist in Core, without a route. All four packages contain registration and activation, including the mail worker and the HTTP routes. [`examples/nestjs-api`](../examples/nestjs-api) runs them.

## What is authoritative?
- Accepted ADRs govern architecture; feature specifications govern behavior; public interfaces and OpenAPI govern interface shapes once reviewed and frozen; migrations govern physical persistence once implemented. Tests are evidence, not a substitute for requirements.
- [Design decisions](DESIGN_DECISIONS.md) captures accepted review topics, not verbatim transcripts. Later decisions supersede earlier ones.
- This pack consolidates discussion and available review summaries. Detailed schema columns and API DTOs introduced during consolidation are **candidate contracts**; review in M0/M1 before freezing. Exact previous review wording was not available for all early phases.
- In a conflict, stop, document the discrepancy and request the maintainer's decision; do not silently alter product or security semantics.

## Baseline
Independent embedded deployments; no SSO, no external IdP server, no organization implementation in core V1.0. No product profile/ownership authorization, no backup email, no admin impersonation or recovery bypass. Active TOTP is MFA; email OTP is only optional email-ownership proof. PostgreSQL authoritative and no database triggers. Four packages; Node 24 LTS for V1.0 and V1.1; upgrade review after V1.1. No CommonJS / Edge runtime commitment.

## Project state
| Milestone | Status |
|---|---|
| Reviews 001–009 | Direction approved |
| Spec consolidation | This baseline, pending repository review |
| M0 | Merged (PRs [2](https://github.com/kernovale/identity-module/pull/2), [3](https://github.com/kernovale/identity-module/pull/3)) without the quality CI and test commands the roadmap requires; M1 added them |
| M1 | Merged on 2027-01-01 as `7e82215` ([PR 4](https://github.com/kernovale/identity-module/pull/4)). CI on `main` passed ([run 53119930740](https://github.com/kernovale/identity-module/actions/runs/53119930740)). See the [M1 report](technical-spikes/M1-REPORT.md) |
| M2 | Merged on 2027-01-02 as `bc04072` ([PR 5](https://github.com/kernovale/identity-module/pull/5)). CI on `main` passed ([run 53247629752](https://github.com/kernovale/identity-module/actions/runs/53247629752)). See the [report](milestones/M2-REPORT.md) and the [plan](milestones/M2-PLAN.md). [Checkpoint A](milestones/M2-CHECKPOINT-A.md) and [SP-008](technical-spikes/SP-008.md) are accepted |
| M3 | M3.2, password login. [Checkpoint A](milestones/M3-CHECKPOINT-A.md) and [Checkpoint B](milestones/M3-CHECKPOINT-B.md) accepted on 2027-01-02. See the [plan](milestones/M3-PLAN.md) |
| M4–M8 | Not started |
| Product implementation / security findings | Registration and activation, see the [M2 report](milestones/M2-REPORT.md) |

## Next steps
1. Review this package and resolve [open validation items](technical-spikes/README.md).
2. Merge documentation only through an owner-reviewed PR. Adapt the existing Engineering Playbook CI template; do not create fake green jobs.
3. Bootstrap workspace and run technical spikes. Freeze exact dependency versions and final schema/HTTP shapes with evidence.
4. Implement vertical slices in [roadmap](ROADMAP.md). No release before the [release gates](RELEASE_POLICY.md).

## Explicitly unresolved
- License and public distribution; choose before public release.
- Exact dependency patches, migration isolation, signing/key operations, KDF benchmark, OpenAPI DTO and client transport edge cases (spikes).
- Independent consumer selection: Goal Tracking preferred, Investment App alternative; owner confirms when M8 is scheduled.
- ASVS control-level applicability/IDs and actual results remain pending; do not claim certification.
- Business-specific data ownership and retention are Host obligations.
