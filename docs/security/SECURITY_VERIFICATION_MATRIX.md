# Security Verification Matrix
**All results pending.** Target applicable ASVS 5.0.0 L2. This is an initial applicability/evidence matrix, not the complete ASVS control inventory. M1 imports official stable control IDs, maps each applicable control / Host obligation, justifies N/A, and M7 fills evidence. No ASVS certification/conformance claim until reviewed evidence warrants it.

| Internal requirement | ASVS control / theme | Owner | Verification evidence needed | Result |
|---|---|---|---|---|
| AUTH-001/EMAIL-001–002 | Authentication / email ownership | Core, adapter | generic status/body/timing; pre-hijack; expired/replayed proofs | Pending |
| PWD-001–004 | Password controls | Core, node, persistence | boundaries, PHC, lockout/reset, concurrency, blocklist | Pending |
| OIDC-001–004 | OAuth / OIDC | Core, node, HTTP | state/nonce/PKCE/claims, intent, account link, replay, redirect | Pending |
| MFA-001–004 | MFA/recovery | Core, node, persistence | OTP vectors, time-step replay, code expiry/recovery restriction | Pending |
| SES-001 | V7.2.1 backend session verification | Core, node, persistence | signature/claims + primary session every request | Pending |
| SES-003 | V7.2.3 reference-token entropy | node, persistence | CSPRNG adapter test and digest-only, strict one-current/reuse | Pending |
| REAUTH-001 | V7.2.4 session credential replacement | Core, persistence, HTTP/BFF | old credentials end, new sid, deadlines preserved | Pending |
| SES-002/004/005 | Session timeouts, revocation and management | Core, persistence, Host | clock, idle/absolute, logout/version and revocation | Pending |
| REAUTH-002/ADMIN-001–003 | sensitive change / access controls | Core, persistence | mutation grants, target bind, admin MFA, escalation denial | Pending |
| AUTHZ-001–004 | authorization | Core + Host | current DB RBAC; resource ownership and cross-account negative tests | Pending |
| SEC-001/PWD-002 | abuse resistance | Core, prisma, node, Host | budgets, proxy trust, lockout, load resource limits | Pending |
| SEC-002 | cryptography and key management | node + Host | known vectors, key rotation/compromise, no key output | Pending |
| SEC-003 | token lifecycle | Core, HTTP | wrong purpose/expired/replay and safe GET/POST | Pending |
| SEC-004/API-002 | API/browser protection | HTTP + Host | origin/CSRF, cookie/header/no-store, no caller mode switch | Pending |
| SEC-005 | security logging, audit | Core, persistence, worker, Host | redaction, audit integrity, retention, delivery retries | Pending |
| SEC-006/INF-003 | fail-closed and integrity | Core, prisma | outage fault injection, transaction security failure commit | Pending |
| INF-001/API-001/004 | architecture and supply chain | Host, CI | independent install, contract checks, scan results/Migration | Pending |

For each ASVS control record: exact version/control ID, applicability and reason, owner, implementation path, test/ref, result Pending/Pass/Fail/Gap/N/A, evidence URL and reviewer. A Host control is not N/A merely because Core doesn't own it. Non-applicable requires rationale. Required internal/security control fail blocks release; no unresolved Critical/High; low residual risk requires mitigation/owner acceptance, never mislabel a gap as pass.
