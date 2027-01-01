# M1 Contract and Architecture Gates
**Status:** approved by the maintainer on 2027-01-01, together with the [19 decisions](M1-REPORT.md#maintainer-decisions). Exceptions: rows that name a later spike or test wait for its result, and two proposals were not discussed and stay open: the email change expiry and the global rate limit. The configuration table for M2 was accepted later ([A3](../milestones/M2-CHECKPOINT-A.md#a3-host-configuration)). Agreed policy stays in the specifications. In the OpenAPI draft only the permission code pattern has changed so far.

**Before M2** marks what registration and activation need. Other items can wait for the named milestone.

## Database and runtime
| Topic | Proposal | Evidence | Needed |
|---|---|---|---|
| Schema and migration ownership | [SP-002](SP-002.md#proposed-ownership-and-drift-strategy): SQL is authoritative, the Host pipeline runs it, released files are immutable | SP-002 | Before M2 |
| Physical columns | The candidate SQL for 22 tables is the starting point. Each slice reviews its own tables before release. Additions to DATA_MODEL: `target_key_id` on grants, and an email change token takes its address only from the change request | SP-002, SP-003 | Before M2 |
| Lock order | [SP-003](SP-003.md#proposed-rules): authorization gate, accounts by ascending ID, then dependent rows. The gate is a locked row in the identity schema, not an advisory lock | SP-003 | Before M2 |
| Expiry of an email change | One `expires_at` on the request, which is authoritative. The copy on the email claim changes in the same transaction. It is set to request time + 24 h, then replaced by verification time + 72 h. `eligible_at` is verification time + 24 h | Schema only, no behaviour test | M5 |
| KDF limits | [SP-004](SP-004.md#proposed-baseline): 1 or 2 parallel hashes, 8 waiting, 2 s | SP-004 | Before M2 |
| Password failure window | Sliding. The fixed window tested in SP-003 can miss five failures across its edge | Not tested | M3 |
| Global rate limit | Not measured. Use the SEC-001 budgets plus the KDF limit; set a global number after the M7 load test | None | M7 |
| Versions | The [SP-001 table](SP-001.md#exact-versions), with Node.js 24.7.0 as the minimum. NestJS 12.8.0 replaces 11 | SP-001, SP-004 | Before M2 |

### Default role and the gate
**Decided 2027-01-01:** assigning the default role at activation (AUTHZ-002) takes only the account lock, not the gate, so activations do not wait for each other. The default role must hold no administration permission, which means no `identity.*` permission. Startup checks it and fails otherwise.

The role comes from deployment, never from the caller. If it was retired meanwhile, it grants nothing, because only active roles count.

**Both additions accepted 2027-01-01** ([M2 decisions A1 and A2](../milestones/M2-CHECKPOINT-A.md)). The startup check alone misses later changes: an administrator or a deployment can edit the role while replicas run, and during a rollout replicas can disagree about which role is the default. Two additions would close this:
1. Activation reads the role's permissions again and refuses to assign a role with an `identity.*` permission (M2).
2. A runtime permission change may not add an `identity.*` permission to the default role (M6).

Nothing here is tested yet.

## Configuration
| Topic | Proposal |
|---|---|
| Input | One typed, immutable object from the Host. Core never reads the environment |
| Startup | Fail on a missing provider, an unsafe policy value, a bad key set or shared key material |
| Policy ranges | Defaults may be made stricter freely. Weaker values need a documented reviewed range per setting |
| Replicas | The same policy and key set everywhere. Rotation follows the order in [SP-005](SP-005.md#findings) |

## HTTP contract
The [draft](../api/openapi.v1.yaml) is valid OpenAPI 3.1.2 (`@redocly/cli` 2.99.0, `spec` rules). The recommended rules add six warnings: one missing licence, four inline schemas under a discriminator, and the callback route, which correctly answers only 303.

| Topic | Problem in the draft | Proposal | Needed |
|---|---|---|---|
| Password length | `maxLength: 128` counts characters before NFC, so some valid passwords are rejected | Raise the raw limit to 2048 and check 15–128 in Core | Before M2 |
| Cookie names | No `__Host-` prefix, which ASVS V3.3.3 requires | `__Host-identity_bff`, `__Host-identity_refresh`, `__Host-identity_workflow`, all with `Path=/`. The prefix forces that path, so the browser sends the refresh cookie to every route of the host | M3 |
| Password change | The body has only the new password. A user with Google linked can reauthenticate with Google, so the current password is never proven, which ASVS V6.2.3 requires | Require password reauthentication for a change when the account has a password | M4 |
| Unions | Two discriminators point at inline schemas, so code generators cannot use them | Name the variants | M3 |
| Transport variants | One schema covers all three profiles, and optional fields hide which ones apply | Publish one resolved document per profile | M3 |
| Refresh errors | Refresh lists 404 and 409, which SES-003 never produces | Keep 400, 401, 403, 429, 500 and 503. 403 is only for a failed CSRF check | M3 |
| CSRF | The draft asks for an origin check and a token but defines neither | On every state-changing request (`POST`, `PUT`, `PATCH`, `DELETE`) that uses or sets a cookie, including login and refresh: require an allowlisted `Origin` and a fixed custom header `X-Identity-CSRF: 1`. Reject a missing `Origin`. Answer 403 with a new code `CSRF_REJECTED`. `GET` is exempt because same-origin `GET` requests and navigations normally carry no `Origin`, so `GET` must never change state. The one exception is the Google callback, protected by one-time state, PKCE and the browser-binding cookie. The header replaces a token: a foreign site cannot send it without a CORS preflight, so this depends on the exact CORS allowlist | M3 |
| Reauthentication target | `target` is an open object | One closed schema per purpose, as below | M4 |
| No pending email change | `GET /me/email-change` does not say what "none" looks like | 404 `RESOURCE_NOT_FOUND` | M5 |
| Browser continuation | The callback result is described in prose only | Callback sets the workflow cookie and answers 303 to the allowlisted page, which calls `POST /auth/continuation` | M5, after SP-006 |

### Grant target
Bind a grant to `HMAC-SHA-256(version, purpose, sorted field names and values)`, each part length-prefixed as in SP-005. Fields are the canonical, non-secret values that define the change, never a password:

| Operation | Bound fields |
|---|---|
| Change email | Normalized new address |
| Revoke own session | Session ID |
| Link Google | Redirect key |
| Set up TOTP | Action `SETUP` |
| Disable TOTP | Action `DISABLE` |
| Suspend or restore an account | Action, account ID |
| Revoke an account's session | Action, account ID, session ID |
| Assign or remove a role | Action, account ID, role ID |
| Create a role | Action and every request field |
| Update a role | Action, role ID and every changed field |
| Retire a role | Action, role ID |
| Replace role permissions | Action, role ID, sorted permission codes |
| Other self-service operations | None; actor, session and purpose are already bound |

Every value the request can change must be bound. An operation added later needs its own row.

**TOTP confirmation takes no grant.** Only setup does. The pending setup authorizes its own confirmation under these conditions: same account and session, unchanged security version, at most 10 minutes, limited attempts, single use. Someone who sees the QR code in that time could confirm with their own device. SP-007 tests the flow.

Use a keyed digest instead of plain SHA-256, because an email address can be guessed. This needs its own HMAC purpose. The grant stores the key ID, so a rotation does not break open grants. SP-005 tested the encoding for HMAC, not this use.

### Recovery codes at first enrollment
The draft already returns `newRecoveryCodes` together with the authentication result. Proposal: create the codes, the factor and the session in one transaction, return the codes once with `no-store`, and never offer them again. If the response is lost, the user signs in with TOTP and regenerates them.

## Plan for the remaining spikes
| Spike | Must finish before | Input from M1 |
|---|---|---|
| SP-008 outbox worker | M2 outbox work | Schema and roles from SP-002, encryption context from SP-005 |
| SP-007 TOTP and recovery | M4 | Locking from SP-003, encryption from SP-005, one-step window, single grant at setup |
| SP-006 Google sign-in | M5 | Verifier encryption from SP-005, continuation proposal above |
