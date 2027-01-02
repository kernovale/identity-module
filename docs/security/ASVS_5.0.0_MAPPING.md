# ASVS 5.0.0 Applicability Map
**Status:** proposed mapping for all level 1 and level 2 controls, pending maintainer review except the gaps, which are decided. This is not a conformance claim.

Control IDs come from the official [ASVS 5.0.0 files](https://github.com/OWASP/ASVS/tree/v5.0.0/5.0/docs_en). Descriptions are not copied; the notes are our own words. Read a control's text there before testing it.

253 controls: 132 Module, 30 Shared, 29 Host, 62 not applicable.

- **Module:** the identity packages must meet it. **Shared:** module and Host each own a part. **Host:** the embedding product must meet it, and M8 checks that the integration guide says so.
- **Result:** `Pending` means no reviewed implementation exists. `M2 part` means that [tests](#evidence-from-m2) cover the control for registration and activation. It is not a pass: later milestones add code that the control also covers, and M7 decides. Spike references are evidence that a design works, not that the product meets the control. `Gap` means an approved requirement or draft does not meet the control as written. `Deviation` means the maintainer accepted that difference.

## Gap decisions
Decided by the maintainer on 2027-01-01. "Conflict" describes the state before the decision.

| Gap | Controls | Conflict | Decision |
|---|---|---|---|
| G1 | V6.3.3 | Level 2 requires MFA, or two combined factors, to access the application. MFA-001 makes it a policy with an optional mode | Three modes stay. The Host must choose one; only `REQUIRED` meets the control |
| G2 | V6.5.5 | A TOTP may live 30 seconds at most. MFA-001 accepts one step either side, so up to about 90 seconds. Single use is still enforced | Accepted deviation: one step either side, single use |
| G3 | V3.3.1, V3.3.3 | Cookies need a `__Host-` name. The OpenAPI draft uses `identity_bff`, `identity_refresh` and `identity_workflow` | Rename with `__Host-` in M3 |
| G4 | V11.2.3 | 128-bit strength needs RSA 3072. The specification sets no key size | ES256 replaces RS256. SP-005 is repeated before M3 |
| G5 | V6.2.8 | Passwords must be verified unmodified. PWD-001 normalizes to NFC | Accepted deviation: keep NFC |
| G6 | V6.1.2, V6.2.4, V6.2.11, V6.2.12 | Common, breached and context-specific lists are needed. Only the mechanism exists | Built-in list of long common passwords, Host product words and the user's email. The Host can replace the list. V6.2.12 stays a gap without a larger breach source |
| G7 | V7.1.2 | The number of parallel sessions must be documented | No limit; every session is visible and revocable |
| G8 | V15.1.1, V15.1.2, V15.2.1 | No remediation time frames or SBOM | Critical 7 days, High 30, Medium 90. SBOM in the release workflow |
| G9 | V16.3.2, V16.3.3 | Failed authorization and attempts to bypass controls must be logged. The candidate event list has no event for denial, rate limits, CSRF or grant mismatch | Add the events, with bounded volume |
| G10 | V6.2.3 | Changing a password must require the current one. Reauthentication with Google also grants the change | The current password is required when the account has one |
| G11 | V6.1.1 | Documentation must explain how malicious lockout is prevented. An attacker can keep a known account locked | Familiar devices get a separate failure count. Design and tests in M3 |
| G12 | V11.5.1 | Values that must not be guessable need 128 bits. The optional email code has six digits, which V6.5.4 allows | Accepted deviation: five attempts, ten minutes |
| G13 | V14.2.1 | No sensitive data in URLs. SEC-003 prefers the fragment only "where feasible" | The proof is always in the fragment |

## Controls
| ID | Level | Applies to | Requirement | Note and planned evidence | Result |
|---|---|---|---|---|---|
| V1.1.1 | 2 | Module | API-002 | Decode and normalize once, at the HTTP boundary; DTO tests | M2 part |
| V1.1.2 | 2 | Shared | SEC-004 | JSON output only; mail templates and Host pages encode their own output | Pending |
| V1.2.1 | 1 | Shared | SEC-004 | JSON content type; Host encodes pages | Pending |
| V1.2.2 | 1 | Module | OIDC-004 | Provider and redirect URLs are built from an allowlist with URL APIs | Pending |
| V1.2.3 | 1 | Shared | SEC-004 | JSON serializer only; Host scripts are its own | Pending |
| V1.2.4 | 1 | Module | INF-003 | Prisma and tagged templates only; lint bans raw string SQL (M2) | M2 part |
| V1.2.5 | 1 | N/A | – | No operating system commands | N/A |
| V1.2.6 | 2 | N/A | – | No LDAP | N/A |
| V1.2.7 | 2 | N/A | – | No XPath | N/A |
| V1.2.8 | 2 | N/A | – | No LaTeX | N/A |
| V1.2.9 | 2 | Module | SEC-004 | No regular expressions from input; review | Pending |
| V1.3.1 | 1 | N/A | – | No HTML input | N/A |
| V1.3.2 | 1 | Module | INF-002 | Lint bans eval and dynamic code in Core; extend to all packages | Pending |
| V1.3.3 | 2 | Module | EMAIL-001 | Mail headers and structured logs; injection tests | M2 part |
| V1.3.4 | 2 | N/A | – | No SVG input | N/A |
| V1.3.5 | 2 | N/A | – | No user templates | N/A |
| V1.3.6 | 2 | Module | OIDC-004 | Outbound calls only to the configured provider; avatar URL is never fetched | Pending |
| V1.3.7 | 2 | Module | EMAIL-001 | Mail templates are fixed in code | M2 part |
| V1.3.8 | 2 | N/A | – | No JNDI | N/A |
| V1.3.9 | 2 | N/A | – | No memcache | N/A |
| V1.3.10 | 2 | N/A | – | No format strings from input | N/A |
| V1.3.11 | 2 | Module | EMAIL-001 | SMTP header injection tests in `packages/identity-node/test/smtp.test.ts` | M2 part |
| V1.4.1 | 2 | N/A | – | Memory-safe runtime; native code only inside Node.js | N/A |
| V1.4.2 | 2 | N/A | – | Memory-safe runtime; native code only inside Node.js | N/A |
| V1.4.3 | 2 | N/A | – | Memory-safe runtime; native code only inside Node.js | N/A |
| V1.5.1 | 1 | N/A | – | No XML | N/A |
| V1.5.2 | 2 | Module | API-002 | JSON with strict schemas; prototype key tests | M2 part |
| V2.1.1 | 1 | Module | API-002 | Requirements and OpenAPI define formats | M2 part |
| V2.1.2 | 2 | Module | API-002 | Cross-field rules in the feature specifications | Pending |
| V2.1.3 | 2 | Module | SEC-001 | Limits are listed in SEC-001 | M2 part |
| V2.2.1 | 1 | Module | API-002 | Boundary tests for every DTO | M2 part |
| V2.2.2 | 1 | Module | API-002 | Core validates again behind the adapter | M2 part |
| V2.2.3 | 2 | Module | API-002 | Purpose, target and context are checked together | M2 part |
| V2.3.1 | 1 | Module | AUTH-003 | Challenge stages in order; negative flow tests | Pending |
| V2.3.2 | 2 | Module | SEC-001 | Budget and lockout tests; SP-003 candidates | M2 part |
| V2.3.3 | 2 | Module | INF-003 | Unit of work; SP-003 fault injection | M2 part |
| V2.3.4 | 2 | Module | DR-007A-12 | Row locks and unique constraints; SP-003 | M2 part |
| V2.4.1 | 2 | Module | SEC-001 | Rate limits and KDF admission; SP-003, SP-004 | M2 part |
| V3.2.1 | 1 | Shared | SEC-004 | JSON API with nosniff; Host pages set their own headers | M2 part |
| V3.2.2 | 1 | Host | SEC-004 | Host renders display names as text | Pending |
| V3.3.1 | 1 | Module | SEC-004 | G3 decided, not implemented | Pending |
| V3.3.2 | 2 | Module | SEC-004 | SameSite per cookie purpose; contract tests | Pending |
| V3.3.3 | 2 | Module | SEC-004 | G3 decided, not implemented | Pending |
| V3.3.4 | 2 | Module | SEC-004 | HttpOnly on every identity cookie | Pending |
| V3.4.1 | 1 | Host | SEC-004 | Host ingress sets HSTS | Pending |
| V3.4.2 | 1 | Shared | SEC-004 | Exact CORS allowlist; Host supplies origins | M2 part |
| V3.4.3 | 2 | Host | SEC-004 | Host pages set CSP | Pending |
| V3.4.4 | 2 | Shared | SEC-004 | Identity responses set nosniff | M2 part |
| V3.4.5 | 2 | Shared | SEC-004 | no-referrer on proof pages | Pending |
| V3.4.6 | 2 | Host | SEC-004 | Host pages set frame-ancestors | Pending |
| V3.5.1 | 1 | Module | SEC-004 | Origin and CSRF check on cookie routes | Pending |
| V3.5.2 | 1 | Module | SEC-004 | JSON content type forces preflight; still check origin | Pending |
| V3.5.3 | 1 | Module | SEC-004 | State changes never use GET; OIDC callback is the documented exception | M2 part |
| V3.5.4 | 2 | Host | INF-001 | Host chooses hostnames per product | Pending |
| V3.5.5 | 2 | N/A | – | No postMessage in the module | N/A |
| V3.7.1 | 2 | Host | SEC-004 | Host frontend | Pending |
| V3.7.2 | 2 | Module | OIDC-004 | Redirect allowlist | Pending |
| V4.1.1 | 1 | Module | API-002 | Contract tests on content type | M2 part |
| V4.1.2 | 2 | Host | SEC-004 | Host ingress redirects | Pending |
| V4.1.3 | 2 | Shared | SEC-001 | Trusted proxy policy; spoofed header tests | M2 part |
| V4.2.1 | 2 | Host | SEC-004 | Host proxy and Node.js HTTP parser configuration | Pending |
| V4.3.1 | 2 | N/A | – | No GraphQL | N/A |
| V4.3.2 | 2 | N/A | – | No GraphQL | N/A |
| V4.4.1 | 1 | N/A | – | No WebSocket | N/A |
| V4.4.2 | 2 | N/A | – | No WebSocket | N/A |
| V4.4.3 | 2 | N/A | – | No WebSocket | N/A |
| V4.4.4 | 2 | N/A | – | No WebSocket | N/A |
| V5.1.1 | 2 | N/A | – | No file upload or download | N/A |
| V5.2.1 | 1 | N/A | – | No file upload or download | N/A |
| V5.2.2 | 1 | N/A | – | No file upload or download | N/A |
| V5.2.3 | 2 | N/A | – | No file upload or download | N/A |
| V5.3.1 | 1 | N/A | – | No file upload or download | N/A |
| V5.3.2 | 1 | N/A | – | No file upload or download | N/A |
| V5.4.1 | 2 | N/A | – | No file upload or download | N/A |
| V5.4.2 | 2 | N/A | – | No file upload or download | N/A |
| V5.4.3 | 2 | N/A | – | No file upload or download | N/A |
| V6.1.1 | 1 | Module | SEC-001 | G11 decided, not implemented | Pending |
| V6.1.2 | 2 | Module | PWD-001 | G6 decided | M2 part |
| V6.1.3 | 2 | Module | AUTH-002 | Password, Google, recovery and reset paths are specified | Pending |
| V6.2.1 | 1 | Module | PWD-001 | 15 characters; SP-004 boundaries | M2 part |
| V6.2.2 | 1 | Module | PWD-004 | Change password route | Pending |
| V6.2.3 | 1 | Module | PWD-004 | G10 decided, not implemented | Pending |
| V6.2.4 | 1 | Module | PWD-001 | G6 decided | M2 part |
| V6.2.5 | 1 | Module | PWD-001 | No composition rules; SP-004 | M2 part |
| V6.2.6 | 1 | Host | PWD-001 | Host form | Pending |
| V6.2.7 | 1 | Host | PWD-001 | Host form | Pending |
| V6.2.8 | 1 | Module | PWD-001 | Accepted deviation G5: NFC normalization is an approved modification | Deviation |
| V6.2.9 | 2 | Module | PWD-001 | 128 characters; SP-004 | M2 part |
| V6.2.10 | 2 | Module | PWD-001 | No periodic expiry | Pending |
| V6.2.11 | 2 | Module | PWD-001 | G6 decided | M2 part |
| V6.2.12 | 2 | Module | PWD-001 | GAP G6: needs a breached-password source. Gate R3 before release, see the [M1 report](../technical-spikes/M1-REPORT.md#work-that-follows-from-the-decisions) | Gap |
| V6.3.1 | 1 | Module | PWD-002 | Lockout, budgets and KDF gate; SP-003 (fixed windows only), SP-004 | Pending |
| V6.3.2 | 1 | Module | ADMIN-001 | No default accounts; trusted bootstrap | Pending |
| V6.3.3 | 2 | Shared | MFA-001 | G1 decided, not implemented. Met only when the Host sets `REQUIRED` | Pending |
| V6.3.4 | 2 | Module | AUTH-002 | Same controls on every path; no undocumented path | Pending |
| V6.4.1 | 1 | Module | EMAIL-001 | Random, expiring, single-use proofs | M2 part |
| V6.4.2 | 1 | Module | AUTH-001 | No hints or secret questions | Pending |
| V6.4.3 | 2 | Module | PWD-003 | Reset never bypasses MFA | Pending |
| V6.4.4 | 2 | Module | MFA-003 | Lost both factors: no self-service in V1 | Pending |
| V6.5.1 | 2 | Module | MFA-001 | Single use; concurrency test as in SP-003 | Pending |
| V6.5.2 | 2 | Module | MFA-003 | 128-bit recovery codes; keyed digest, SP-005 | Pending |
| V6.5.3 | 2 | Module | SEC-002 | CSPRNG; SP-005 | M2 part |
| V6.5.4 | 2 | Module | MFA-003 | 128-bit codes; 6-digit email code | Pending |
| V6.5.5 | 2 | Module | MFA-001 | Accepted deviation G2: a one-step window accepts a TOTP for longer than 30 seconds | Deviation |
| V6.6.1 | 2 | N/A | – | No telephone network | N/A |
| V6.6.2 | 2 | Module | EMAIL-002 | Each code bound to its own proof, not to the requesting client (M2 decision A6); SP-005 context test | M2 part |
| V6.6.3 | 2 | Module | EMAIL-002 | Five attempts and recipient budget | M2 part |
| V6.8.1 | 2 | Module | OIDC-002 | Key is issuer plus subject | Pending |
| V6.8.2 | 2 | Module | OIDC-001 | SP-006 | Pending |
| V6.8.3 | 2 | N/A | – | No SAML | N/A |
| V6.8.4 | 2 | Module | REAUTH-001 | Fresh provider proof is checked; SP-006 | Pending |
| V7.1.1 | 2 | Module | SES-002 | 30 minutes idle, 24 hours absolute; justify any deviation from NIST SP 800-63B | Pending |
| V7.1.2 | 2 | Module | SES-004 | G7 decided, not implemented | Pending |
| V7.1.3 | 2 | Module | OIDC-001 | Google session is independent; document it | Pending |
| V7.2.1 | 1 | Module | SES-001 | Verification in the backend with the primary database; SP-005 token part | Pending |
| V7.2.2 | 1 | Module | SES-001 | Tokens issued per session | Pending |
| V7.2.3 | 1 | Module | SES-003 | 256 random bits; SP-005 | Pending |
| V7.2.4 | 1 | Module | REAUTH-001 | New session and tokens on reauthentication | Pending |
| V7.3.1 | 2 | Module | SES-002 | Boundary tests; SP-003 | Pending |
| V7.3.2 | 2 | Module | SES-002 | Boundary tests; SP-003, SP-005 | Pending |
| V7.4.1 | 1 | Module | SES-004 | Next check denies; SP-003 | Pending |
| V7.4.2 | 1 | Module | SES-005 | Suspend and delete revoke all; SP-003 | Pending |
| V7.4.3 | 2 | Module | SES-005 | Sensitive changes revoke all sessions | Pending |
| V7.4.4 | 2 | Host | SES-004 | Host user interface | Pending |
| V7.4.5 | 2 | Module | ADMIN-002 | Admin session revoke | Pending |
| V7.5.1 | 2 | Module | REAUTH-002 | Purpose-bound grants | Pending |
| V7.5.2 | 2 | Module | SES-004 | Session list and revoke with reauthentication | Pending |
| V7.6.1 | 2 | Module | OIDC-001 | Document that provider logout does not end the session | Pending |
| V7.6.2 | 2 | Module | OIDC-001 | Session starts only from an explicit action | Pending |
| V8.1.1 | 1 | Shared | AUTHZ-001 | Identity rules specified; Host owns resource rules | Pending |
| V8.1.2 | 2 | Shared | AUTHZ-001 | DTO fields for identity; Host for product data | Pending |
| V8.2.1 | 1 | Shared | AUTHZ-001 | Default deny and permission tests | Pending |
| V8.2.2 | 1 | Shared | AUTHZ-004 | Self-ownership tests; Host owns product resources | Pending |
| V8.2.3 | 2 | Module | ADMIN-003 | Projections and strict DTOs | Pending |
| V8.3.1 | 1 | Module | AUTHZ-002 | Checks in Core, not only in guards | Pending |
| V8.4.1 | 2 | Module | INF-001 | One deployment per product; token audience tests, SP-005 | Pending |
| V9.1.1 | 1 | Module | SES-001 | SP-005 (RS256 only) | Pending |
| V9.1.2 | 1 | Module | SES-001 | ES256 only; SP-005 tested RS256, repeat before M3 | Pending |
| V9.1.3 | 1 | Module | SES-001 | Keyring only, no jku or jwk; SP-005 | Pending |
| V9.2.1 | 1 | Module | SES-001 | SP-005 (RS256 only) | Pending |
| V9.2.2 | 2 | Module | SES-001 | typ check; SP-005 | Pending |
| V9.2.3 | 2 | Module | SES-001 | Audience check; SP-005 | Pending |
| V9.2.4 | 2 | Module | INF-001 | One issuer, audience and key set per product | Pending |
| V10.1.1 | 2 | Module | OIDC-001 | Provider tokens stay in the backend and are not stored | Pending |
| V10.1.2 | 2 | Module | OIDC-001 | State, nonce and browser binding; SP-006 | Pending |
| V10.2.1 | 2 | Module | OIDC-001 | PKCE and state; SP-006 | Pending |
| V10.2.2 | 2 | N/A | – | One provider in V1; revisit when a second is added | N/A |
| V10.3.1 | 2 | N/A | – | Not an OAuth resource server; tokens are first-party, see V9 | N/A |
| V10.3.2 | 2 | N/A | – | Not an OAuth resource server; tokens are first-party, see V9 | N/A |
| V10.3.3 | 2 | N/A | – | Not an OAuth resource server; tokens are first-party, see V9 | N/A |
| V10.3.4 | 2 | N/A | – | Not an OAuth resource server; tokens are first-party, see V9 | N/A |
| V10.4.1 | 1 | N/A | – | Not an authorization server | N/A |
| V10.4.2 | 1 | N/A | – | Not an authorization server | N/A |
| V10.4.3 | 1 | N/A | – | Not an authorization server | N/A |
| V10.4.4 | 1 | N/A | – | Not an authorization server | N/A |
| V10.4.5 | 1 | N/A | – | Not an authorization server | N/A |
| V10.4.6 | 2 | N/A | – | Not an authorization server | N/A |
| V10.4.7 | 2 | N/A | – | Not an authorization server | N/A |
| V10.4.8 | 2 | N/A | – | Not an authorization server | N/A |
| V10.4.9 | 2 | N/A | – | Not an authorization server | N/A |
| V10.4.10 | 2 | N/A | – | Not an authorization server | N/A |
| V10.4.11 | 2 | N/A | – | Not an authorization server | N/A |
| V10.5.1 | 2 | Module | OIDC-001 | Nonce; SP-006 | Pending |
| V10.5.2 | 2 | Module | OIDC-002 | Subject is the key; SP-006 | Pending |
| V10.5.3 | 2 | Module | OIDC-001 | Exact issuer; SP-006 | Pending |
| V10.5.4 | 2 | Module | OIDC-001 | Audience equals client ID; SP-006 | Pending |
| V10.5.5 | 2 | N/A | – | No back-channel logout | N/A |
| V10.6.1 | 2 | N/A | – | Not an OpenID Provider | N/A |
| V10.6.2 | 2 | N/A | – | Not an OpenID Provider | N/A |
| V10.7.1 | 2 | N/A | – | Not an authorization server | N/A |
| V10.7.2 | 2 | N/A | – | Not an authorization server | N/A |
| V10.7.3 | 2 | N/A | – | Not an authorization server | N/A |
| V11.1.1 | 2 | Shared | SEC-002 | Key management runbook; Host operates it | Pending |
| V11.1.2 | 2 | Module | SEC-002 | Inventory in the SP-005 report | Pending |
| V11.2.1 | 2 | Module | SEC-002 | Node.js crypto and jose only | Pending |
| V11.2.2 | 2 | Module | SEC-002 | Key IDs, PHC parameters and rotation; SP-004, SP-005 | M2 part |
| V11.2.3 | 2 | Module | SEC-002 | G4 decided, not implemented | Pending |
| V11.3.1 | 1 | Module | SEC-002 | GCM only; no PKCS#1 v1.5 encryption | M2 part |
| V11.3.2 | 1 | Module | SEC-002 | AES-256-GCM; SP-005 | M2 part |
| V11.3.3 | 2 | Module | SEC-002 | GCM tag and context; SP-005 | M2 part |
| V11.4.1 | 1 | Module | SEC-002 | SHA-256; TOTP hash undecided, see SP-005 | Pending |
| V11.4.2 | 2 | Module | PWD-001 | Argon2id; SP-004 | M2 part |
| V11.4.3 | 2 | Module | SEC-002 | SHA-256 | Pending |
| V11.4.4 | 2 | N/A | – | No keys are derived from passwords | N/A |
| V11.5.1 | 2 | Module | SEC-002 | Accepted deviation G12: the 6-digit email code has about 20 bits | Deviation |
| V11.6.1 | 2 | Module | SEC-002 | ES256; key checks at startup, SP-005 tested RS256, repeat before M3 | Pending |
| V12.1.1 | 1 | Host | SEC-004 | Host ingress | Pending |
| V12.1.2 | 2 | Host | SEC-004 | Host ingress | Pending |
| V12.1.3 | 2 | Host | SEC-004 | Only if the Host uses mTLS | Pending |
| V12.2.1 | 1 | Host | SEC-004 | Host ingress | Pending |
| V12.2.2 | 1 | Host | SEC-004 | Host ingress | Pending |
| V12.3.1 | 2 | Shared | SEC-004 | TLS to PostgreSQL, SMTP and Google; refuse plaintext in production | M2 part |
| V12.3.2 | 2 | Shared | SEC-004 | Certificate checks stay on; adapter tests | M2 part |
| V12.3.3 | 2 | Host | SEC-004 | Host network | Pending |
| V12.3.4 | 2 | Host | SEC-004 | Host trust store | Pending |
| V13.1.1 | 2 | Shared | INF-001 | Module lists PostgreSQL, SMTP and Google | Pending |
| V13.2.1 | 2 | Host | INF-004 | Host credentials | Pending |
| V13.2.2 | 2 | Module | INF-004 | Least-privilege roles; SP-002 | M2 part |
| V13.2.3 | 2 | Host | INF-004 | No default credentials; Host provisions | Pending |
| V13.2.4 | 2 | Shared | OIDC-004 | Module lists destinations; Host enforces egress | Pending |
| V13.2.5 | 2 | Host | OIDC-004 | Host egress | Pending |
| V13.3.1 | 2 | Host | SEC-002 | Host secret manager | Pending |
| V13.3.2 | 2 | Host | SEC-002 | Host access policy | Pending |
| V13.4.1 | 1 | Host | INF-004 | Host image; packages contain dist only, SP-001 | Pending |
| V13.4.2 | 2 | Shared | SEC-004 | No debug output in responses | M2 part |
| V13.4.3 | 2 | Host | SEC-004 | Host web server | Pending |
| V13.4.4 | 2 | Host | SEC-004 | Host ingress | Pending |
| V13.4.5 | 2 | Host | SEC-004 | Host decides on documentation and monitoring routes | Pending |
| V14.1.1 | 2 | Shared | SEC-005 | [Classification for M2](../milestones/M2-CHECKPOINT-A.md#a8-data-classification) accepted | M2 part |
| V14.1.2 | 2 | Shared | SEC-005 | Retention and encryption rules exist; complete with 14.1.1 | Pending |
| V14.2.1 | 1 | Module | SEC-003 | G13 decided | M2 part |
| V14.2.2 | 2 | Module | SEC-004 | no-store on sensitive responses | M2 part |
| V14.2.3 | 2 | Module | SEC-005 | No third-party calls except provider and SMTP | Pending |
| V14.2.4 | 2 | Shared | SEC-005 | Encryption and retention tests | M2 part |
| V14.3.1 | 1 | Host | SES-004 | Host clears client state; module clears cookies | Pending |
| V14.3.2 | 2 | Module | SEC-004 | Cache-Control: no-store | M2 part |
| V14.3.3 | 2 | Shared | SEC-004 | No refresh token in browser storage; Host keeps the rule | Pending |
| V15.1.1 | 1 | Module | INF-001 | G8; periods and their start are in the [release policy](../RELEASE_POLICY.md#vulnerability-remediation), daily scan in `audit.yml` | Pending |
| V15.1.2 | 2 | Module | INF-001 | G8 decided, not implemented | Pending |
| V15.1.3 | 2 | Module | SEC-001 | KDF cost and limits; SP-004 | M2 part |
| V15.2.1 | 1 | Module | INF-001 | G8 decided, not implemented | Pending |
| V15.2.2 | 2 | Module | SEC-001 | KDF gate; SP-004 | M2 part |
| V15.2.3 | 2 | Shared | INF-001 | Packages ship dist only; Host image | M2 part |
| V15.3.1 | 1 | Module | ADMIN-003 | Projections | Pending |
| V15.3.2 | 2 | Module | OIDC-004 | No redirects followed on provider calls; SP-006 | Pending |
| V15.3.3 | 2 | Module | API-002 | Strict DTOs reject unknown fields | M2 part |
| V15.3.4 | 2 | Shared | SEC-001 | Trusted proxy policy | M2 part |
| V15.3.5 | 2 | Module | INF-002 | Strict TypeScript and lint | Pending |
| V15.3.6 | 2 | Module | API-002 | Maps for lookups; SP-005 prototype key test | Pending |
| V15.3.7 | 2 | Module | API-002 | Reject duplicate parameters | Pending |
| V16.1.1 | 2 | Shared | SEC-005 | Event taxonomy; Host logs | Pending |
| V16.2.1 | 2 | Module | SEC-005 | Event fields: time, type, outcome, subject, trace | Pending |
| V16.2.2 | 2 | Shared | SEC-005 | UTC timestamps; Host synchronizes clocks | Pending |
| V16.2.3 | 2 | Shared | SEC-005 | Events in PostgreSQL; Host log sinks | Pending |
| V16.2.4 | 2 | Shared | SEC-005 | Structured events | Pending |
| V16.2.5 | 2 | Module | SEC-005 | Redaction tests | M2 part |
| V16.3.1 | 2 | Module | SEC-005 | AUTHENTICATION_ATTEMPT | Pending |
| V16.3.2 | 2 | Module | SEC-005 | G9 decided, not implemented | Pending |
| V16.3.3 | 2 | Module | SEC-005 | G9 decided, not implemented | Pending |
| V16.3.4 | 2 | Module | SEC-006 | Unexpected and dependency failures | Pending |
| V16.4.1 | 2 | Module | SEC-005 | Structured encoding; injection tests | Pending |
| V16.4.2 | 2 | Shared | SEC-005 | Runtime cannot change events, SP-002; Host protects logs | Pending |
| V16.4.3 | 2 | Host | SEC-005 | Host ships logs elsewhere | Pending |
| V16.5.1 | 2 | Module | API-003 | Problem details without internals | M2 part |
| V16.5.2 | 2 | Module | SEC-006 | 503, no fallback; SP-003, SP-005 | M2 part |
| V16.5.3 | 2 | Module | SEC-006 | Errors deny; SP-003 fault injection | M2 part |
| V17.1.1 | 2 | N/A | – | No WebRTC | N/A |
| V17.2.1 | 2 | N/A | – | No WebRTC | N/A |
| V17.2.2 | 2 | N/A | – | No WebRTC | N/A |
| V17.2.3 | 2 | N/A | – | No WebRTC | N/A |
| V17.2.4 | 2 | N/A | – | No WebRTC | N/A |
| V17.3.1 | 2 | N/A | – | No WebRTC | N/A |
| V17.3.2 | 2 | N/A | – | No WebRTC | N/A |

## Evidence from M2
For registration, resend and activation only. Commit and results are in the [M2 report](../milestones/M2-REPORT.md).

| Controls | Tests | What they cover |
|---|---|---|
| V1.1.1, V1.5.2, V2.1.1, V2.2.1, V4.1.1, V15.3.3 | [http](../../packages/identity-nestjs/test/http.test.ts), [openapi](../../tests/contract/openapi.test.ts) | Strict bodies, one decoding, content type, unknown fields and prototype keys |
| V2.2.2, V2.2.3 | [registration](../../packages/identity-core/test/registration.test.ts), [domain](../../packages/identity-core/test/domain.test.ts) | Core validates again behind the adapter and checks proof, purpose and account together |
| V1.2.4 | [eslint.config.js](../../eslint.config.js) | Lint rule against raw SQL. Its own faults were checked in the M2.3 review |
| V1.3.3, V1.3.7, V1.3.11 | [smtp](../../packages/identity-node/test/smtp.test.ts) | Header and content injection, fixed templates |
| V2.1.3, V2.3.2, V2.4.1, V6.6.3 | [limits](../../packages/identity-prisma/test/limits.test.ts), [races](../../packages/identity-prisma/test/races.test.ts), [registration](../../packages/identity-core/test/registration.test.ts) | Limits across replicas, before hashing. Code: five attempts, ten in 15 minutes |
| V2.3.3, V2.3.4 | [registration](../../packages/identity-prisma/test/registration.test.ts), [races](../../packages/identity-prisma/test/races.test.ts) | One transaction per change, simultaneous registration and activation |
| V3.2.1, V3.4.4, V14.2.2, V14.3.2 | [http](../../packages/identity-nestjs/test/http.test.ts) | `nosniff` and `no-store` on every answer, also refusals |
| V3.4.2 | [example](../../tests/database/example.test.ts) | Example only. The Host sets the allowed origin |
| V3.5.3 | [http](../../packages/identity-nestjs/test/http.test.ts) | Only `POST` changes anything |
| V4.1.3, V15.3.4 | [proxies](../../packages/identity-nestjs/test/proxies.test.ts), [http](../../packages/identity-nestjs/test/http.test.ts) | Spoofed `X-Forwarded-For`, trusted proxies |
| V6.1.2, V6.2.1, V6.2.4, V6.2.5, V6.2.9, V6.2.11 | [domain](../../packages/identity-core/test/domain.test.ts), [registration](../../packages/identity-core/test/registration.test.ts), [security](../../packages/identity-node/test/security.test.ts) | 14, 15, 128 and 129 characters, block list, product words, email address. Registration and restart only |
| V6.4.1, V6.5.3, V6.6.2, V14.2.1 | [registration](../../packages/identity-core/test/registration.test.ts), [security](../../packages/identity-node/test/security.test.ts), [registration](../../tests/database/registration.test.ts) | Random, expiring, single-use proofs. The link proof is only in the fragment |
| V11.2.2, V11.3.1, V11.3.2, V11.3.3 | [keys](../../packages/identity-node/test/keys.test.ts), [security](../../packages/identity-node/test/security.test.ts) | AES-256-GCM with context, key IDs, rotation, revoked keys |
| V11.4.2, V15.1.3, V15.2.2 | [hashing](../../packages/identity-node/test/hashing.test.ts), [hashing-failure](../../packages/identity-node/test/hashing-failure.test.ts) | Argon2id with the approved parameters, bounded queue |
| V12.3.1, V12.3.2 | [tls](../../packages/identity-prisma/test/tls.test.ts), [smtp](../../packages/identity-node/test/smtp.test.ts) | PostgreSQL and SMTP. Certificates are checked. Plaintext to another machine is refused for SMTP, and for PostgreSQL needs an explicit `sslmode=disable` |
| V13.2.2 | [rights](../../packages/identity-prisma/test/rights.test.ts) | Runtime and maintenance roles, also refused at startup when too strong |
| V13.4.2, V16.5.1 | [http](../../packages/identity-nestjs/test/http.test.ts), [leaks](../../tests/database/leaks.test.ts) | Problem answers without internals |
| V14.1.1, V14.2.4, V16.2.5 | [leaks](../../tests/database/leaks.test.ts), [cleanup](../../packages/identity-prisma/test/cleanup.test.ts) | Search through every column, event, answer and output; retention periods |
| V15.2.3 | [host](../../tests/packed/host.test.ts), [verify.mjs](../../spikes/sp-001/scripts/verify.mjs) | Packages contain only what they need |
| V16.5.2, V16.5.3 | [outages](../../packages/identity-prisma/test/outages.test.ts), [http](../../tests/database/http.test.ts) | Database, key and queue failures refuse with 503 and change nothing |
