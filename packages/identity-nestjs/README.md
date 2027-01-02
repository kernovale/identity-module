# identity-nestjs
HTTP routes of the Identity Module for NestJS 12 with Express. [`examples/nestjs-api`](../../examples/nestjs-api) is a complete application.

```ts
const identity = await createIdentity(settings, ports); // see identity-node

const transport = { profile: "BROWSER_COOKIE", allowedOrigins: ["https://app.example.com"] } as const;
@Module({
  imports: [IdentityNestModule.register({ identity, transport, observe })],
  providers: [{ provide: APP_GUARD, useClass: AccessGuard }],
})
class AppModule {}

const app = await NestFactory.create(AppModule);
// Only if browsers call the API directly.
app.enableCors({ origin: ["https://app.example.com"], credentials: true, methods: ["GET", "POST"],
  allowedHeaders: ["Content-Type", "Authorization", "X-Identity-CSRF"], exposedHeaders: ["Retry-After"] });
useIdentityHttp(app);
await app.listen(3000);
```

`useIdentityHttp` checks route, content type, size and JSON before anything else reads the body. Call it once: after CORS and security headers, and before any body parser that you add. The start fails without it.

## Routes
Default path `/api/v1/identity`, changed with `path`. Each [profile](#transport-profiles) has its own OpenAPI file with bodies and answers.

| Route | Success |
|---|---|
| `POST /auth/register` | 202, the same for every address |
| `POST /auth/email-verification/resend` | 202, the same for every address |
| `POST /auth/email-verification/confirm` | 204, without login |
| `POST /auth/login` | 200 with the credentials of the profile |
| `POST /sessions/refresh` | 200 with new credentials. Not in `WEB_BFF` |
| `POST /sessions/logout` | 204, also when the session had ended before |
| `GET /sessions/current`, `GET /sessions` | 200. The list has pages: `limit` up to 100, `cursor` |

Everything else under the path answers 404. With `app.setGlobalPrefix`, exclude the path (`exclude: ["api/v1/identity/*path"]`), or the start fails.

## Transport profiles
Your code chooses one profile for each mount. No request can change it.

| | `WEB_BFF` | `BROWSER_COOKIE` | `NATIVE_TOKEN` |
|---|---|---|---|
| For | Web application with a server of its own. Preferred | Page that calls the API directly | Mobile and desktop applications, servers |
| Client keeps | One cookie, no token | Access token in memory, refresh token in a cookie | Access token in memory, refresh and device token in the secure storage of the system |
| Proves the session with | The cookie | `Authorization: Bearer` | `Authorization: Bearer` |
| Contract | [OpenAPI](../../docs/api/openapi.v1.web-bff.yaml) | [OpenAPI](../../docs/api/openapi.v1.browser-cookie.yaml) | [OpenAPI](../../docs/api/openapi.v1.native-token.yaml) |

For a web and a native client, register the module twice with different paths and the same `identity`. Each profile can be used once.

**Cookies** are `__Host-identity_refresh`, `__Host-identity_device` and `__Host-identity_bff`, always `Secure; HttpOnly; SameSite=Strict; Path=/`. No option changes that.
- With `BROWSER_COOKIE`, page and API must share one site, such as `app.example.com` and `api.example.com`. Otherwise use `WEB_BFF`.
- After a click on a link in an email or on another site, the first page request carries no cookie. A page that your server renders then shows the user as signed out until the next request.
- With internal domain endings such as `.test`, `.internal`, `.local` or `.lan`, WebKit on Linux stored no cookie for a page and an API on two hosts ([SP-009](../../docs/technical-spikes/SP-009.md)). Use `WEB_BFF` there.

**CSRF.** Login, refresh and logout of both browser profiles need an `Origin` from `allowedOrigins`, compared exactly, and the header `X-Identity-CSRF: 1`. Otherwise they answer 403 `CSRF_REJECTED` and do nothing. With `WEB_BFF` the same holds for every route of yours behind `@Authenticated()`, except `GET`, `HEAD` and `OPTIONS`, **so these must never change anything**. A native mount refuses every request with an `Origin`. This check does not depend on your CORS setup.

**Refresh one at a time.** Two uses of one refresh token look like theft: the session ends and the user gets a mail. So several tabs must do login, refresh and logout one at a time, for example with the Web Locks API. That also keeps the late refusal of an old refresh from clearing the cookie of a newer login. After a 503, use the same token again only if the answer says `"retrySafe": true`. After any other failure, 500 and no answer included, sign in again. Refusals such as 403 and 429 leave the token as it was.

### A BFF
Implement `BffSessions`: store the credentials on the server, encrypted, under the hash of a random secret that the browser gets with `setBffCookie`. The comments of the interface hold the rules. [`MemoryBffSessions`](../../examples/nestjs-api/src/bff-sessions.ts) follows them in memory; a real one needs a table and a row lock instead. When `store` fails after a login, the module ends the new session and answers 503.

A BFF that runs on another server than this API uses a `NATIVE_TOKEN` mount over the internal network. It must send the address of the browser in `X-Forwarded-For` and be listed in `trustedProxies`, or all its users share one limit.

## Your own routes
```ts
@Controller("notes")
@Authenticated()
class NotesController {
  @Get() list(@CurrentPrincipal() { accountId }: VerifiedPrincipal) { /* only rows of accountId */ }
  @Post() @MeaningfulActivity() add(@CurrentPrincipal() principal: VerifiedPrincipal, @Body() body: unknown) { /* ... */ }
}
```

- `AccessGuard` refuses every route that has neither `@Authenticated()` nor `@Public()`. The nearest one counts: a method before its controller.
- `@Authenticated()` brings the guard along. A route **without any mark** is refused only when `AccessGuard` covers the whole application, so keep `APP_GUARD`. A guard of yours that needs the principal runs after ours with `APP_GUARD`. Without it, write `@Authenticated()` above `@UseGuards()`.
- `@Authenticated()` proves who calls, and not what they may do. Check in your own code that the object belongs to `accountId`. Permissions come with M6.
- **`@MeaningfulActivity()`** keeps a session alive, after the handler has succeeded. Without it on any route, every session ends 30 minutes after login, however busy the user is. Mark what a user does on purpose, never polling or background loading. With `@Sse()` the route answers 500. Do not use it on a handler that takes `@Res()` and answers later.
- When one mount is a `WEB_BFF` and another is not, name the profile: `@Authenticated("WEB_BFF")`. Otherwise the route answers 500.
- Refusals are an `IdentityAccessException`, an `HttpException` whose body is the same `application/problem+json` as on our routes. Your exception filter can change it.

## What the Host must know
- **Proxies.** The limits per client need its real address. List your reverse proxies in `trustedProxies`; they must add the client to `X-Forwarded-For`. Other headers are ignored. List only the proxies, not the whole internal network: a client inside a trusted network can choose the address that is counted. The start refuses host names, IPv4 networks larger than /8, IPv6 networks larger than /7, and IPv6 networks that contain IPv4 addresses. Express' own `trust proxy` setting has no effect here. An entry that the proxy wrote and that is no address counts for the proxy, so all its clients then share one limit.
- **Listen on TCP.** A Unix socket has no client address, so those requests are dropped.
- **A global guard of your own** must let the identity routes pass that are `Public`: `reflector.getAllAndOverride(Public, [context.getHandler(), context.getClass()])`.
- **Global interceptors and pipes of the Host also run here.** They must not log bodies or change answers. What they throw is answered as 403, 429 or 503 when it has that status, and as 500 otherwise.
- **`observe`** gets every 500 and 503 of this module with a fixed code and the `traceId` of the answer, never a message text. Errors of your own middleware go to your own error handling. Alert on both. `INTERNAL_ERROR` is a bug or a wrong setup.
- **Minimum answer time.** Register, resend and confirm, and login answer no earlier than `limits.minimumAnswerMs`, 500 by default, so that the time does not show whether an address is registered. It works only while the work takes less. **One client can cause longer work:** it fills the queue for password hashes and then registers the address it wants to test. So the value should be higher than (`hashing.queueLength` / `hashing.concurrency`, rounded up, + 1) × the time of one hash, plus 2 × `limits.minimumDatabaseMs` for the database work of a login, which pauses before and after the hash. Measure that time on your server while `hashing.concurrency` hashes run at once, because they slow each other down. With 125 ms per hash and the defaults (queue 8, concurrency 1) that is 1,125 + 200 = 1,325 ms. Raise the value (up to 2000) or shorten the queue. With the defaults and more than about 200 ms per hash, only a shorter queue helps. This matters for login too: when the work exceeded the minimum, the slowest of eight logins at once came 1 to 2 ms later for an existing account than for an unknown one.
- **Fixed time for database work.** At login and registration, the database work around the password hash takes at least `limits.minimumDatabaseMs`, 100 by default and never less. Otherwise a full hash queue would use up the minimum answer time, and the database work would show again whether an address is registered. Raise it (up to 1000) when your database is slow or many replicas share it: it must be longer than this work takes, also when many logins for one account wait for each other. In our measurement 18 at once took up to 14 ms on a quiet machine and 55 ms on a busy one. It adds to the answer: twice at login, before and after the hash, and once at registration. Answers stay at `minimumAnswerMs` only while queue, hash and these pauses take less.
- **MFA.** `mfa.mode` is required and accepts only `DISABLED` until M4. An account with an `identity.*` permission cannot sign in until then; `observe` of Core reports `MFA_UNAVAILABLE`.
- **Sessions.** `accessTokens.issuer` and `accessTokens.audience` are required and must differ between products and environments. There is no limit for the number of sessions of an account. `sessions.authenticate` asks the database for every request, so a revocation works at once, and a database that is away or only reads gives an error and never "not signed in".
- **`ACTIVITY_NOT_RECORDED` and `SESSION_NOT_REPLACED`** come from `observe` after an answer that succeeded: a session may end too early, or the one before a new login still lives.
- **Alert on `REUSE_NOT_RECORDED`** from `observe` of Core: a used refresh token came back, but its session may not have been ended, mostly because the `outbox` key is missing. A thief may still use that session.
- **A missing signing key shows at login** as 503 for a correct password only, because the token is signed last. The start refuses without that key, so this needs a fault while the process runs.
- **Time limits** for slow clients belong to the HTTP server and the reverse proxy. After `app.close()`, Node.js no longer limits a request that is half sent, so close the remaining connections after a while, as the example does.
- **One copy of `identity-core`.** It is a peer dependency: all identity packages need the same version, or errors are not recognised.
- **Direct use.** Inject `IDENTITY` to call the same use cases from your own code. They apply the same rules, and you pass the client address yourself.
