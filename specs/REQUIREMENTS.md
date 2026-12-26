# Requirements Baseline
V1.0 embedded independent identity library; no centralized accounts / multi-tenant shared identity server / cross-product SSO. TypeScript API and optional HTTP; identity holds minimal profile and account lifecycle, product owns business profile and resource authorization. No organization-level storage/API in V1.0; V1.1 organization extension is scoped invited membership, further specification required. Native mobile password/MFA/session supported; complete native Google integration deferred candidate. Passkey and email-as-MFA not included. Node.js 24 LTS both V1.0 and V1.1.

The detailed normative rules are in the [feature index](README.md). The following trace maps scope to milestone and associated controls.
| Requirements | Delivery |
|---|---|
| INF-001–004 | M0/M1 onward |
| ACC-001–004 | M2/M5 |
| AUTH-001–004, EMAIL-001–002 | M2/M3 |
| SES-001–005 | M3 and regression through M7 |
| PWD-001–004, MFA-001–004, REAUTH-001–002 | M3/M4 |
| OIDC-001–004, EMAIL-003 | M5 |
| AUTHZ-001–004, ADMIN-001–003 | M6 |
| SEC-001–006, API-001–004 | Every applicable slice and M7/M8 |

## Non-functional acceptance
Core independent of framework, database, network and Node runtime. Primary-DB session and permission checks; fail closed; auditable, atomic sensitive updates, strict credential lifecycle, no secrets in output. Eventual delivery via encrypted outbox, not eventual safety state. Explicit test/verification and migration before release. V1 performance targets set after benchmark, not invented. Public APIs versioned, typed and backwards-compatible where promised. See [release gates](../docs/RELEASE_POLICY.md).
