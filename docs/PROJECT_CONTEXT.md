# Project Context
**Baseline:** V1.0 design, consolidated 2026-12-26 (Asia/Taipei). **Status:** approved planning direction; implementation not started.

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
| M0 | Workspace foundation merged without the quality CI and test commands the roadmap requires; M1 added them |
| M1 | Technical work complete and decisions made. Follow-up work remains before M2, including tests of NestJS 12 and the new authorization gate: see the [M1 report](technical-spikes/M1-REPORT.md) |
| M2–M8 | Not started |
| Product implementation / security findings | Not yet available |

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
