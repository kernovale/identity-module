# identity-nestjs
HTTP routes of the Identity Module for NestJS 12 with Express. [`examples/nestjs-api`](../../examples/nestjs-api) is a complete application.

```ts
const identity = await createIdentity(settings, ports); // see identity-node

@Module({ imports: [IdentityNestModule.register({ identity, observe })] })
class AppModule {}

const app = await NestFactory.create(AppModule);
app.enableCors({ origin: "https://app.example.com" }); // if browsers call the API directly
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
- **Proxies.** The limits per client need its real address. List your reverse proxies in `trustedProxies`; they must add the client to `X-Forwarded-For`. Other headers are ignored. The start refuses host names, IPv4 networks larger than /8, IPv6 networks larger than /7, and IPv6 networks that contain IPv4 addresses. Express' own `trust proxy` setting has no effect here. An entry that the proxy wrote and that is no address counts for the proxy, so all its clients then share one limit.
- **Listen on TCP.** A Unix socket has no client address, so those requests are dropped.
- **Access.** `Public` marks a route that needs no account. `AccessGuard` refuses every route without a mark; use it for the whole application with `APP_GUARD`. A global guard of your own must let these routes pass: `reflector.get(Public, context.getHandler())`.
- **Global interceptors and pipes of the Host also run here.** They must not log bodies or change answers.
- **`observe`** gets every 500 and 503 with a fixed code and the `traceId` of the answer, never a message text. Alert on both. `INTERNAL_ERROR` is a bug or a wrong setup.
- **Time limits** for slow clients belong to the HTTP server and the reverse proxy.
- **Direct use.** Inject `IDENTITY` to call the same use cases from your own code. They apply the same rules, and you pass the client address yourself.
