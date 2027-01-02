# Host Integration Reference
Registration, activation (M2), login and sessions (M3) exist. Everything else here is design; do not treat those names as compiled APIs.

## Installation (M2)
The packages are not published. `tests/packed/host.test.ts` runs these steps with packed files.

1. Install all four packages in the same version. `identity-core` is a peer dependency of the others.
2. In the deployment pipeline also install `prisma` 7.10.1, with **these overrides in your own `package.json` or `pnpm-workspace.yaml`**. Packages cannot pass overrides on, and without them the Prisma CLI brings two packages with known vulnerabilities:

   ```json
   { "overrides": { "effect": "3.22.6", "mysql2": "3.27.0" } }
   ```
3. Prepare the database roles and run `identity-migrate`, as in the [identity-prisma README](../packages/identity-prisma/README.md). It accepts only a Prisma engine whose hash it knows.
4. Create keys (also a key pair for access tokens, an issuer and an audience for each environment), settings, API and worker as in the [example](../examples/nestjs-api/README.md). Details are in the READMEs of [identity-node](../packages/identity-node/README.md) and [identity-nestjs](../packages/identity-nestjs/README.md).
5. Optional: to give every new account a role, create it with `deployRoles` and name its code as `defaultRole` in the settings of `createIdentity` and `checkConfiguration`. **Without that setting accounts activate without a role, and M2 has no way to add it later.**
6. Schedule `cleanUp` daily. Never migrate at application start.

The Host owns HTTPS, the confirmation page, CORS, secrets, backups, logs and alerts.

## Composition
Host chooses typed config + deployment identifier, keys, PostgreSQL identity schema, explicit security/clock/provider ports; compose via createIdentity; inject facade into product modules and optionally IdentityNestModule.register/registerAsync. Direct Core calls use same rules as HTTP. Do not accept principal from request body; verify current server credentials and authority.

```mermaid
flowchart LR
  H[Product bootstrap] --> I[Identity facade]
  H --> B[Business service: goal / watchlist]
  B --> V[VerifiedPrincipal + hasPermission]
  V --> I
  B --> O[Product ownership validation]
  O --> D[(Product records)]
  I --> S[(Identity records)]
```
A product-defined permission such as goal.item.manage (illustrative code) is granted through roles; business service must still verify account owns target. Using accountId as FK/logical reference does not allow identity deletion to cascade product records. Two products install same package version but own independent IDs/accounts, issuers, keys, audiences, DB and sessions. Token from product A cannot authenticate to B.
 
## Web/native integration
What a web or mobile client needs for login and sessions (M3). Contract: the OpenAPI file of its profile, see [transport profiles](../packages/identity-nestjs/README.md#transport-profiles).

| Situation | Client does |
|---|---|
| Any change in a browser | `X-Identity-CSRF: 1`, and `credentials: "include"` when the API is on another host |
| `ACCESS_TOKEN_EXPIRED` | One refresh for the whole client, then the request once more. A BFF client never sees this code |
| Several tabs | Login, refresh and logout one at a time over all tabs, for example with one Web Lock. Otherwise the late refusal of an old refresh can clear the cookie of a newer login |
| `SESSION_INVALID` | Forget the credentials, show the login |
| 503 of a refresh with `retrySafe: true` | The same refresh again, later |
| 503 of a refresh otherwise, 500, or no answer | Show the login. Never the same refresh token again |
| Other 503 | Try again later, stay signed in |
| 403 | Never refresh |
| Start of a page (`BROWSER_COOKIE`) | Refresh to get an access token. 401 means: not signed in |
| `CHALLENGE_REQUIRED` | Not sent before M4. Treat unknown values of `kind` as an error |

See [transport contract](../specs/contracts/http-api-contract.md). BFF preferred; direct SPA memory access + secure refresh cookie; native secure storage refresh, no generic native Google callback V1.0 promise. Coordinate refresh/reauth across tabs or process; on uncertain old refresh result sign in again. 403 not refresh, 503 not automatically logout. OIDC callback allowlist, no token in redirect. Complete MFA/recovery or provider linking before full access.

## Independent consumer criteria (M8)
Separate repository installing actual packed artifacts (not source link); candidate Goal Tracking preferred, Investment alternative. Minimal real product feature creates/reads/changes own item and rejects other account; own catalog, profile/policy, two independent deployments and invalid cross-product credentials, migrations and upgrade. No copying Core or private imports. Record actual evidence / issues and remediate. A sample harness alone proves packaging, not adoption. Public npm release needs real independent consumer and separate license/public approval.
