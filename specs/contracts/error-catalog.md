# Error Catalog (API-003)
RFC 9457 application/problem+json. Example:
```json
{"type":"urn:kernovale:identity:error:permission-denied","title":"Permission denied","status":403,"code":"PERMISSION_DENIED","traceId":"7df8b8e25c1149e0"}
```
Stable codes for machine behavior; title/message human-readable, not parsed for logic. No stack/SQL, raw credentials, sensitive existence clues or internal enum details. Public disclosure depends on proof level. `VALIDATION_FAILED` may carry `errors`, a list of `field` and `reason` with fixed values from the OpenAPI file; it never repeats input, and an unknown field is reported as `body` without its name. HTTP 401 bearer challenge uses WWW-Authenticate; 429 coarse rate limit may provide Retry-After; 503 transient infra not invalid credentials.

| Code | HTTP | Client / disclosure |
|---|---:|---|
| VALIDATION_FAILED | 400, 413, 415 | 413 body too large, 415 wrong content type. Correct input; expose only safe format/policy validation |
| AUTHENTICATION_FAILED | 400 | Generic login failure, or wrong original password with a valid email proof; no account state, unverified email, missing MFA or lockout disclosure |
| INVALID_CHALLENGE | 400 | Restart or continue according to allowed flow; no cross-purpose leak |
| ACCESS_TOKEN_EXPIRED | 401 | After claims/signature/source validation; single coordinated refresh |
| SESSION_INVALID | 401 | Clear invalid credentials; prompt login |
| CSRF_REJECTED | 403 | `Origin` or `X-Identity-CSRF` missing or wrong. Nothing was done |
| PERMISSION_DENIED | 403 | Do not refresh; deny |
| REAUTHENTICATION_REQUIRED | 403 | Start purpose-specific reauth |
| RESOURCE_NOT_FOUND | 404 | Hide existence where required |
| CONFLICT | 409 | Only after authorized operation; no anonymous email oracle |
| PROTECTED_ROLE | 403 | Authorized admin safe message; never expose hidden accounts |
| LAST_AUTHENTICATION_METHOD | 409 | Authorized self cannot remove last usable primary login method |
| RATE_LIMIT_EXCEEDED | 429 | Coarse budget; respect Retry-After |
| INTERNAL_ERROR | 500 | Generic failure; trace correlation |
| IDENTITY_UNAVAILABLE | 503 | Fail closed, signal transient issue; do not directly logout. Refresh adds `retrySafe`: only `true` allows the same token again, otherwise sign in again |

Public 202 message for register/resend/forgot: "If eligible, further instructions will be sent." No account-dependent status/shape; test measurable timing variation and bounded dummy work. Answers that depend on an address take at least `minimumAnswerMs`, also 400 and 503 (M2 decision A9). The database work before and after the hash of a login, and after the hash of a registration, also takes a fixed time ([M3 decision A8](../../docs/milestones/M3-CHECKPOINT-A.md#a8-limits-hashing-and-timing)). Authentication challenge is a successful 200 workflow outcome, not MFA bypass or error. 201 for created admin role; 204 empty for logout/revoke/mutations; no universal success envelope. Code names RESOURCE_NOT_FOUND/CONFLICT/INTERNAL_ERROR are consolidation defaults, freeze with DTO review.
