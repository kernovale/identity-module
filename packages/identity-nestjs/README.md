# identity-nestjs
HTTP routes of the Identity Module for NestJS 12 with Express. [`examples/nestjs-api`](../../examples/nestjs-api) is a complete application.

```ts
const identity = await createIdentity(settings, ports); // see identity-node

@Module({ imports: [IdentityNestModule.register({ identity, observe })] })
class AppModule {}

const app = await NestFactory.create(AppModule);
app.enableCors({ origin: "https://app.example.com" }); // if browsers call the API directly; also set exposedHeaders: ["Retry-After"]
useIdentityHttp(app);
await app.listen(3000);
```

`useIdentityHttp` checks route, content type, size and JSON before anything else reads the body. Call it once: after CORS and security headers, and before any body parser that you add. The start fails without it.

## Routes
Default path `/api/v1/identity`, changed with `path`. Only `POST`. The [OpenAPI file](../../docs/api/openapi.v1.yaml) describes bodies and answers.

| Route | Success |
|---|---|
| `/auth/register` | 202, the same for every address |
| `/auth/email-verification/resend` | 202, the same for every address |
| `/auth/email-verification/confirm` | 204, without login |

Everything else under the path answers 404. With `app.setGlobalPrefix`, exclude the path (`exclude: ["api/v1/identity/*path"]`), or the start fails.

## What the Host must know
- **Proxies.** The limits per client need its real address. List your reverse proxies in `trustedProxies`; they must add the client to `X-Forwarded-For`. Other headers are ignored. List only the proxies, not the whole internal network: a client inside a trusted network can choose the address that is counted. The start refuses host names, IPv4 networks larger than /8, IPv6 networks larger than /7, and IPv6 networks that contain IPv4 addresses. Express' own `trust proxy` setting has no effect here. An entry that the proxy wrote and that is no address counts for the proxy, so all its clients then share one limit.
- **Listen on TCP.** A Unix socket has no client address, so those requests are dropped.
- **Access.** `Public` marks a route that needs no account. `AccessGuard` refuses every route without a mark; use it for the whole application with `APP_GUARD`. A global guard of your own must let these routes pass: `reflector.getAllAndOverride(Public, [context.getHandler(), context.getClass()])`.
- **Global interceptors and pipes of the Host also run here.** They must not log bodies or change answers. What they throw is answered as 403, 429 or 503 when it has that status, and as 500 otherwise.
- **`observe`** gets every 500 and 503 of this module with a fixed code and the `traceId` of the answer, never a message text. Errors of your own middleware go to your own error handling. Alert on both. `INTERNAL_ERROR` is a bug or a wrong setup.
- **Minimum answer time.** Register, resend and confirm, and login in Core, answer no earlier than `limits.minimumAnswerMs`, 500 by default, so that the time does not show whether an address is registered. It works only while the work takes less. **One client can cause longer work:** it fills the queue for password hashes and then registers the address it wants to test. So the value should be higher than (`hashing.queueLength` / `hashing.concurrency`, rounded up, + 1) × the time of one hash, plus at least `limits.minimumDatabaseMs` for the database. Measure that time on your server while `hashing.concurrency` hashes run at once, because they slow each other down. With 125 ms per hash and the defaults (queue 8, concurrency 1) the product is 1,125 ms. Raise the value (up to 2000) or shorten the queue. With the defaults and more than about 220 ms per hash, only a shorter queue helps.
- **Fixed time for database work.** At login and registration, the database work around the password hash takes at least `limits.minimumDatabaseMs`, 100 by default and never less. Otherwise a full hash queue would use up the minimum answer time, and the database work would show again whether an address is registered. Raise it (up to 1000) when your database is slow or many replicas share it: it must be longer than this work takes, also when many logins for one account wait for each other. In our measurement 18 at once took up to 14 ms on a quiet machine and 55 ms on a busy one. It adds to the answer: twice at login, before and after the hash, and once at registration. Answers stay at `minimumAnswerMs` only while queue, hash and these pauses take less.
- **MFA.** `mfa.mode` is required and accepts only `DISABLED` until M4. An account with an `identity.*` permission cannot sign in until then; `observe` of Core reports `MFA_UNAVAILABLE`.
- **Login and sessions have no route yet.** `authentication.login` and `sessions` of Core work; the routes, cookies and guards follow in M3.4. Until then a Host would have to protect cookies and check `Origin` itself, so do not build on it before.
- **Sessions.** `accessTokens.issuer` and `accessTokens.audience` are required and must differ between products and environments. There is no limit for the number of sessions of an account. `sessions.authenticate` asks the database for every request, so a revocation works at once, and a database that is away or only reads gives an error and never "not signed in".
- **Never repeat a refresh.** When its answer is lost, the client must sign in again: a second use of the same token counts as theft, ends the session and sends a mail.
- **Alert on `REUSE_NOT_RECORDED`** from `observe` of Core: a used refresh token came back, but its session may not have been ended, mostly because the `outbox` key is missing. A thief may still use that session.
- **A missing signing key shows at login** as 503 for a correct password only, because the token is signed last. The start refuses without that key, so this needs a fault while the process runs.
- **Time limits** for slow clients belong to the HTTP server and the reverse proxy. After `app.close()`, Node.js no longer limits a request that is half sent, so close the remaining connections after a while, as the example does.
- **One copy of `identity-core`.** It is a peer dependency: all identity packages need the same version, or errors are not recognised.
- **Direct use.** Inject `IDENTITY` to call the same use cases from your own code. They apply the same rules, and you pass the client address yourself.
