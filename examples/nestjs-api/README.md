# Example: NestJS API and mail worker
Registration and activation with all four packages. For local use; the comments say what a real deployment does differently.

1. Build everything from the repository root: `pnpm install && pnpm build`.
2. Prepare a PostgreSQL 18 database as in the [identity-prisma README](../../packages/identity-prisma/README.md): three login roles, `bootstrap.sql`, `identity-migrate`.
3. Here, copy `.env.example` to `.env`, set the database URL, and replace the key lines with the output of `pnpm keys`.
4. Start a mail server for tests on port 1025, for example Mailpit.
5. Start both processes: `node --env-file=.env dist/api.js` and `node --env-file=.env dist/worker.js`.

```sh
curl -i localhost:3000/api/v1/identity/auth/register -H 'content-type: application/json' \
  -d '{"email":"you@example.test","password":"violet harbour lantern"}'
```

The mail holds a link to `IDENTITY_CONFIRMATION_PAGE`. That page belongs to your web application, which is not part of this example. It reads the proof behind `#proof=` and posts it together with the password:

```sh
curl -i localhost:3000/api/v1/identity/auth/email-verification/confirm -H 'content-type: application/json' \
  -d '{"verificationAction":"CONFIRM_EXISTING_CREDENTIAL","proofToken":"<proof>","password":"violet harbour lantern"}'
```

204 means that the account is active. Login works in Core and gets its routes in M3.4.

Files: `settings.ts` reads the environment, `api.ts` and `worker.ts` are the two processes, `app.module.ts` is the product with its own route.
