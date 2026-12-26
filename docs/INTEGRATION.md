# Host Integration Reference
**Design only.** Do not treat sample names as compiled APIs until contracts frozen.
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
See [transport contract](../specs/contracts/http-api-contract.md). BFF preferred; direct SPA memory access + secure refresh cookie; native secure storage refresh, no generic native Google callback V1.0 promise. Coordinate refresh/reauth across tabs or process; on uncertain old refresh result sign in again. 403 not refresh, 503 not automatically logout. OIDC callback allowlist, no token in redirect. Complete MFA/recovery or provider linking before full access.

## Independent consumer criteria (M8)
Separate repository installing actual packed artifacts (not source link); candidate Goal Tracking preferred, Investment alternative. Minimal real product feature creates/reads/changes own item and rejects other account; own catalog, profile/policy, two independent deployments and invalid cross-product credentials, migrations and upgrade. No copying Core or private imports. Record actual evidence / issues and remediate. A sample harness alone proves packaging, not adoption. Public npm release needs real independent consumer and separate license/public approval.
