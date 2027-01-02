# Threat Model — V1 baseline
**Method:** STRIDE applied to assets and trust boundaries. Risk classification provisional until M1 evidence and owner review. Threats here are defensive scenarios, not exploit instructions.

## Assets, actors, boundaries
Assets: password hashes, JWT private key/keyring, TOTP secrets, OTP/recovery action proofs, refresh histories, security version, permission catalog, email claim registry, audit/outbox, account profile and provider subject.
Actors: anonymous user, account owner, malicious authenticated user, delegated admin, privileged deployment operator, external provider, worker, database. Trust boundaries: client→HTTP, HTTP→Core, core→adapter/DB, adapter→OIDC/SMTP, worker→DB/provider, deployment secrets, CI supply chain. Host owns TLS/reverse proxy, product resource ownership, secrets, and product data.

```mermaid
flowchart LR
  subgraph U[Untrusted zone]
    C[Browser / native]
  end
  subgraph H[Trusted product process]
    T[Transport + schema / CSRF]
    I[Core security decisions]
    P[Persistence adapter]
  end
  subgraph D[Protected state]
    DB[(Identity schema)]
    K[Key provider]
  end
  C --> T --> I --> P --> DB
  K --> I
  I --> G[External OIDC provider]
  DB --> W[Worker]
  W --> E[External mail provider]
```

| Threat / STRIDE | Impact | Mitigation / requirements | Evidence |
|---|---|---|---|
| Account pre-hijack / spoofing | Unauthorized activation | verified-owner reclaim + credential proof, unique claim (AUTH-001) | [M2 tests](../milestones/M2-REPORT.md#1-requirements) |
| Enumeration / disclosure | Account privacy | generic public outcomes/timing/dummy work, rate limits (AUTH-001, SEC-001) | Same answers and a minimum answer time. **Open:** on a slow server one client can exceed it by filling the hash queue. In `OTP` mode a missing code key shows accounts by 503 instead of 400. See the [remaining risks](../milestones/M2-REPORT.md#9-remaining-risks) |
| Password abuse / DoS | takeover / resource exhaustion | Argon2id, blocklist, lockout budgets and bounded KDF (PWD-001/002) | SP-004, load pending |
| Malicious lockout | attacker keeps a known account locked | Separate failure count for familiar devices, lock capped at 15 minutes (PWD-002) | Design and tests in M3 |
| OAuth spoof/tamper | wrong account or link | state/nonce/PKCE, bound transaction, subject+issuer, local proof/MFA (OIDC-001–004) | SP-006 pending |
| Recovery replay / tamper | MFA bypass | time step + recovery consumption atomic, restricted replacement (MFA-001–004) | SP-007 pending |
| Refresh theft / replay | active session misuse | digest only, strict rotation, reuse revoke, DB validation (SES-001/003) | concurrency pending |
| Stale sessions / privileges | security bypass | primary state every request, security version, current RBAC (SES-005, AUTHZ-001) | revocation regression pending |
| CSRF / redirect manipulation | unauthorized actions/token leak | CSRF, no caller transport switch, allowlist redirects, no token URL (SEC-004, OIDC-004) | HTTP negative pending |
| Admin escalation / elevation | compromise other accounts | protected roles, delegation diff, no self assignment, local MFA, grant (ADMIN-001–002, REAUTH-001–002) | admin concurrency pending |
| Resource ownership bypass | cross-account records | verified principal and product ownership (AUTHZ-004) | second consumer pending |
| Credential race / tamper | conflicting claims or state | native constraints and explicit lock order, UoW (INF-003, EMAIL-003) | SP-003 and [M2 tests](../milestones/M2-REPORT.md#1-requirements). EMAIL-003: M5 |
| Audit or outbox disclosure / repudiation | lost evidence/secrets | redaction, encrypted outbox, append-only normal audit, leases (SEC-005) | SP-008 and [M2 tests](../milestones/M2-REPORT.md#1-requirements) |
| External failure / DoS | unsafe fail-open | 503 on indispensable state, bounded resources and retry (SEC-006) | fault injection pending |
| Dependency/secrets compromise | systemic | least privilege CI, verified pins, secret scanning, key rotation | release review pending |

Review at every security-sensitive PR and M7. Residual risks include attack on trusted operator/host or database, provider outage, email delivery duplicates, client malware and already-authorized in-flight requests. Do not claim these are eliminated. Escalation of key compromise or security finding follows incident runbook.
