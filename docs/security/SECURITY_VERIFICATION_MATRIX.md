# Security Verification Matrix
**No requirement has passed.** `M2 part` means that tests cover it for registration and activation, see the [evidence from M2](ASVS_5.0.0_MAPPING.md#evidence-from-m2) and the [M2 report](../milestones/M2-REPORT.md). Target applicable ASVS 5.0.0 L2. This matrix follows internal requirements. The [ASVS map](ASVS_5.0.0_MAPPING.md) lists every level 1 and 2 control with its owner and known gaps. M7 fills evidence. The M1 column links experiments on candidates; they show that a design works and never turn a result into a pass. No ASVS certification/conformance claim until reviewed evidence warrants it.

| Internal requirement | ASVS control / theme | Owner | Verification evidence needed | M1 candidate evidence | Result |
|---|---|---|---|---|---|
| AUTH-001/EMAIL-001–002 | Authentication / email ownership | Core, adapter | generic status/body/timing; pre-hijack; expired/replayed proofs | SP-003 claim race | M2 part |
| PWD-001–004 | Password controls | Core, node, persistence | boundaries, PHC, lockout/reset, concurrency, blocklist | SP-004; SP-003 lockout | M2 part |
| OIDC-001–004 | OAuth / OIDC | Core, node, HTTP | state/nonce/PKCE/claims, intent, account link, replay, redirect | None, SP-006 | Pending |
| MFA-001–004 | MFA/recovery | Core, node, persistence | OTP vectors, time-step replay, code expiry/recovery restriction | SP-005 encryption only; SP-007 | Pending |
| SES-001 | V7.2.1 backend session verification | Core, node, persistence | signature/claims + primary session every request | SP-005 token part (ES256) | Pending |
| SES-003 | V7.2.3 reference-token entropy | node, persistence | CSPRNG adapter test and digest-only, strict one-current/reuse | SP-003 rotation; SP-005 entropy | Pending |
| REAUTH-001 | V7.2.4 session credential replacement | Core, persistence, HTTP/BFF | old credentials end, new sid, deadlines preserved | None | Pending |
| SES-002/004/005 | Session timeouts, revocation and management | Core, persistence, Host | clock, idle/absolute, logout/version and revocation | SP-003 deadlines and version | Pending |
| REAUTH-002/ADMIN-001–003 | sensitive change / access controls | Core, persistence | mutation grants, target bind, admin MFA, escalation denial | SP-003 administrator races | Pending |
| AUTHZ-001–004 | authorization | Core + Host | current DB RBAC; resource ownership and cross-account negative tests | None | Pending |
| SEC-001/PWD-002 | abuse resistance | Core, prisma, node, Host | budgets, proxy trust, lockout, load resource limits | SP-003 budgets (fixed windows) and lockout (sliding window); SP-004 gate | M2 part |
| SEC-002 | cryptography and key management | node + Host | known vectors, key rotation/compromise, no key output | SP-005 (ES256) | M2 part |
| SEC-003 | token lifecycle | Core, HTTP | wrong purpose/expired/replay and safe GET/POST | None | M2 part |
| SEC-004/API-002 | API/browser protection | HTTP + Host | origin/CSRF, cookie/header/no-store, no caller mode switch | SP-009 cookies and CSRF | M2 part |
| SEC-005 | security logging, audit | Core, persistence, worker, Host | redaction, audit integrity, retention, delivery retries | SP-002 append-only role; SP-003 event commit | M2 part |
| SEC-006/INF-003 | fail-closed and integrity | Core, prisma | outage fault injection, transaction security failure commit | SP-003 lost connection; SP-005 key failure | M2 part |
| INF-001/API-001/004 | architecture and supply chain | Host, CI | independent install, contract checks, scan results/Migration | SP-001; SP-002; root boundary tests | M2 part |

For each ASVS control record: exact version/control ID, applicability and reason, owner, implementation path, test/ref, result Pending/Pass/Fail/Gap/Deviation/N/A, evidence URL and reviewer. A Host control is not N/A merely because Core doesn't own it. Non-applicable requires rationale. Required internal/security control fail blocks release; no unresolved Critical/High; low residual risk requires mitigation/owner acceptance, never mislabel a gap as pass. A deviation is an accepted difference, not a pass.
