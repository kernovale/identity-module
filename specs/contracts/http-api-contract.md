# HTTP API Contract (API-002)
Base path reference `/api/v1/identity`, configurable by Host. JSON camelCase, UTC ISO 8601 timestamps, UUID account/session/role IDs. Package version independent of HTTP major. REST + explicit commands, GET safe for application state (OIDC callback protocol exception), verification page GET no mutation. Errors RFC 9457; success direct resource / discriminated result, 204 no body, generic 202 public submissions. The [OpenAPI draft](../../docs/api/openapi.v1.yaml) is the full design. `pnpm openapi` makes one file for each profile from it, with implemented operations only. Clients use those: [WEB_BFF](../../docs/api/openapi.v1.web-bff.yaml), [BROWSER_COOKIE](../../docs/api/openapi.v1.browser-cookie.yaml), [NATIVE_TOKEN](../../docs/api/openapi.v1.native-token.yaml).

## Access and transport
| Server-selected profile | Credential delivery | Protected request | Refresh |
|---|---|---|---|
| WEB_BFF (preferred) | BFF stores identity tokens server side, browser opaque secure session cookie | BFF validates/forwards trusted bearer, browser session cookie CSRF where relevant | BFF only |
| BROWSER_COOKIE | access token to browser memory; refresh HttpOnly Secure cookie | Bearer access, cookie context where needed | Cookie only, CSRF check |
| NATIVE_TOKEN | access in memory, refresh in OS secure storage | Bearer access | body refreshToken |

Each mount has one profile, set by the Host ([M3 decision A7](../../docs/milestones/M3-CHECKPOINT-A.md#a7-transport-and-http)). Cookies are `__Host-identity_refresh`, `__Host-identity_device` and, set by the Host, `__Host-identity_bff`. Changes that use or set a cookie need a listed `Origin` and `X-Identity-CSRF: 1`. The check comes before the body is read, so a foreign form gets 403 and is counted. A native mount refuses requests with `Origin`. All three cookies are `SameSite=Strict`, also the one of the BFF: a page that the server renders after a click in an email shows the user as signed out until the next request, which Hosts must know ([M3 decision B3](../../docs/milestones/M3-CHECKPOINT-B.md#decisions)). Profile never comes from a request parameter. Do not expose transport switch or BFF raw identity credentials to browser. Browser OIDC callback delivers protected cookie/continuation; direct SPA can obtain access via coordinated refresh using established cookie; no full session if challenge required. No access/refresh tokens in URL/log, no browser refresh body, no Local Storage refresh. Identity transport and product BFF cookie lifecycle are Host responsibilities; reauth replaces both if needed. Cookie defaults to Secure, HttpOnly, appropriate SameSite/path, origin/CSRF check including login, logout, refresh, mutation. Native uses explicit token mode only. `Cache-Control: no-store` sensitive responses.

Authentication result via HTTP: AUTHENTICATED with safe profile-specific credentials or CHALLENGE_REQUIRED with purpose, expiry and protected restricted context. Challenge credential not a JWT/full session. Body challengeToken is candidate for native/direct flow; browser OAuth continuation may bind HttpOnly workflow cookie. Exactly one permitted mode; validate operation purpose. Reauth grant candidate header X-Reauthentication-Grant (no URL/log), body fields and header names are **implementation contract proposals** pending freeze; policy already agreed. TOTP setup and confirmation require the current authorized context. Setup requires a grant; confirmation relies on the pending setup instead of a second grant (REAUTH-002). Required enrollment and recovery use their restricted challenge instead of a grant. Pending setup secret issuance details to finalize without weakening policy.

## Endpoint groups (prefix omitted)
| Group | Routes (see OpenAPI for verbs and DTOs) |
|---|---|
| Public auth | register, login, email-verification confirm/resend, password-reset request/confirm |
| Google | auth/google/start, auth/google/callback, auth/continuation, auth/account-linking/confirm |
| Challenge | auth/mfa/totp/verify, auth/mfa/recovery/verify, auth/mfa/enrollment start/confirm |
| Current account | me, me/profile, me/deletion, me/password set/change |
| Email change | me/email-change POST/GET, confirm, cancel; auth/email-change/cancel scoped token |
| External | me/external-identities/google/link and DELETE me/external-identities/google |
| MFA | me/mfa, me/mfa/totp/setup, confirm, DELETE me/mfa/totp, me/mfa/recovery-codes/regenerate |
| Session | sessions/refresh, logout, logout-all, current, sessions, DELETE sessions/:sessionId |
| Reauth | me/reauthentication/start/confirm, OIDC purpose callback as applicable |
| Permissions | me/permissions |
| Admin | accounts list/detail, suspend/restore, account session list/revoke, account role put/delete, roles list/create/detail/patch/retire/permissions put, permissions list, security-events list |

Public register/resend/forgot syntactically valid + coarse admitted requests have same 202 body. Invalid input can return 400 with non-account-dependent fields. For public primary failure use generic 400, not authorization oracle. Protected bearer 401 with WWW-Authenticate; 403 permission or reauth denial; 404 hide forbidden resource; 409 visible verified conflict; 429 coarse rate; 503 infrastructure. 302/303 redirect provider result to configured destination only (proposed 303 final). Cursor opaque, default 20 max 100, stable timestamp + ID sort; validated allowlist and filter semantics; no total by default. Admin MFA and permission checks mandatory; UI visibility is not authorization. No public bootstrap, purge, impersonation, arbitrary permission creation or raw audit export. Default-deny route declarations.

Security-sensitive response is not cached; no raw provider, credential, hash, securityVersion, counters, encryption metadata or DB errors. TOTP setup secret and new recovery codes only at time of issuance; use no-store and never log. Generic error handling and explicit domain error mapping in [error catalog](error-catalog.md).
