# Security Architecture
**Baseline:** applicable OWASP ASVS 5.0.0 Level 2; no attestation. Internal controls [SEC-001–006](../specs/security/security.md) normative. [Threat model](security/THREAT_MODEL.md), [verification matrix](security/SECURITY_VERIFICATION_MATRIX.md), [key management](security/KEY_MANAGEMENT.md), [incident response](security/INCIDENT_RESPONSE.md).

```mermaid
flowchart TD
  C[Untrusted client] --> T[TLS / trusted proxy / CSRF / schema validation]
  T --> L[Shared rate limit and admission]
  L --> A[Primary authentication / OIDC]
  A --> M[Restricted MFA and recovery]
  M --> S[Signed JWT plus primary DB session]
  S --> R[Current RBAC and resource ownership]
  R --> O[Sensitive action: reauth + target grant]
  O --> U[UoW: state + audit + outbox]
  U --> DB[(PostgreSQL primary)]
  K[Separated key provider] --> A
  K --> S
  K --> U
  DB --> W[Worker; encrypted payload and lease]
```

Security controls independent from product UI. Default deny, fail closed on indispensable dependency; do not confuse 403 authorization with 401 authentication or 503 infrastructure. Authentication / OTP / MFA / refresh / administration limits as SEC-001. Native and browser credentials isolated. No secrets in logs or read models, no external calls inside sensitive transaction. Sensitive rules tested at every slice, not postponed to final hardening.

## Credential and retention policy summary
| Item | Default |
|---|---|
| Password | 15–128 characters NFC; local blocklist; Argon2id 64 MiB, iterations 3, parallelism 4, salt 128b, output 256b |
| Password failure | 5 in any 15m (sliding), escalating 1/2/4/8/15m; cap; no extend on blocked; reset clears password lock only |
| Email verification | link 1h; optional email OTP 6 digits 10m/5 attempts, not MFA; resend 60s, delivery 5/hr |
| Pending registration | maximum 24h |
| Password reset | 30m, single use, revoke all/no auto-login |
| TOTP | RFC6238, 6 digits, 30s, ±1, one active + one pending; replay atomically denied |
| MFA challenge / enrollment | 5m/5 attempts; enrollment 10m; shared account budget 10/15m |
| Recovery codes | 10 × 128b, keyed digest, once; restricted replacement |
| Email change | after verification 24h cooling; verified reservation expiry 72h |
| Access / idle / absolute | 5m / 30m / 24h; authoritative PostgreSQL |
| Refresh | 256b opaque, digest only; strict rotate/reuse revoke one family; no grace |
| Reauth | 5m purpose-bound one-use grant; replacement session retains deadlines |
| Retention | temp expired +24h, family terminal +30d, audit 90d, logs 30d, outbox terminal metadata 7d |

Defaults configurable only through trusted reviewed policies; cannot weaken required protections silently. Deployment owners manage HTTPS, origin policy, key storage, rate limit capacity and provider accounts. Audit events append-only ordinary API; secure owner-controlled retention/purge.

## External standards and reference material
- [OWASP ASVS 5.0.0](https://asvs.owasp.org/) and [session controls V7.2.4](https://cornucopia.owasp.org/taxonomy/asvs-5.0/07-session-management/02-fundamental-session-management-security)
- [RFC 9457 Problem Details](https://www.rfc-editor.org/rfc/rfc9457), [RFC 9110 HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110)
- [RFC 6238 TOTP](https://www.rfc-editor.org/rfc/rfc6238), [RFC 7636 PKCE](https://www.rfc-editor.org/rfc/rfc7636), [RFC 9700 OAuth Security BCP](https://www.rfc-editor.org/rfc/rfc9700)
- [Google OIDC](https://developers.google.com/identity/openid-connect/openid-connect), [OpenAPI](https://spec.openapis.org/oas/)
- [Node.js releases](https://nodejs.org/en/about/previous-releases), [Prisma documentation](https://www.prisma.io/docs), [GitHub Actions secure use](https://docs.github.com/en/actions/reference/security/secure-use).
Reference sources support verification, not a claim all controls are implemented. Check exact applicable requirements at release audit.
