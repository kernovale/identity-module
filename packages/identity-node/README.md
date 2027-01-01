# identity-node
Node.js adapters for the Identity Module: password hashing, blocklist, keys, message encryption, mail worker, SMTP. Needs Node.js 24.7.0 or later.

## API process
`createNodeSecurity` gives Core everything except persistence. Call it inside the port factory:

```ts
const identity = await createIdentity(settings, (configuration) => {
  const security = createNodeSecurity(configuration, { keys: { outbox, rateLimit } }); // and emailCode in OTP mode
  return { ...security, unitOfWork: persistence.unitOfWork, rateLimits: persistence.rateLimits, checks: [...security.checks, persistence.check], observe };
});
```

Create it once per process, because its limit for parallel hashing holds for one object only.

## Worker process
```ts
const worker = await createMailWorker(checkConfiguration(settings), { queue: persistence.outbox, keys: outbox, mail: createSmtpSender(smtp), observe });
worker.start(); // later: await worker.stop()
```

Use the same settings and `outbox` keys as the API. Only the worker checks the mail settings, so an API process starts without them.

- **Mail is delivered at least once.** A crash between sending and recording sends again, with the same `Message-ID`.
- `observe` gets fixed codes without addresses. Alert on `KEY_UNAVAILABLE`, `PAYLOAD_UNREADABLE`, `OUTBOX_UNAVAILABLE`, `INTERNAL_ERROR` and many `RETRY` or `FAILED`.
- `DELIVERED` means that the provider took the mail, not that it arrived.
- Update workers before the API when a release changes the message format.

## Keys
Each purpose has its own list: `outbox`, `rateLimit`, and `emailCode` in `OTP` mode. A key has an `id`, a `state`, 32 random bytes and a `check` value, which finds wrong bytes at startup. Create both once:

```ts
const key = randomBytes(32); // into the secret store
keyCheckValue(key); // next to the ID in the configuration, not secret
```

To rotate, first add the new key as `VERIFICATION_ONLY` everywhere, then make it `ACTIVE` and the old one `VERIFICATION_ONLY`. Remove the old one when nothing uses it any more: `outbox` after 24 hours, `emailCode` after one hour, `rateLimit` at once, where every limit then starts from zero. Keys have no end date, so a wrong clock cannot switch one off. Use `REVOKED` for a key that leaked: its waiting mails and codes stop working.

## Mail
`createSmtpSender` needs TLS with a valid certificate (`IMPLICIT` or `STARTTLS`) and credentials. `NONE` works only for localhost. A server that refuses the recipient or the mail (55x) ends the message. Every other failure, also a policy refusal (5.7.x), is tried again. `template` replaces the English default texts, and any object with `send` and `check` replaces SMTP.

## Blocklist
[`data/blocklist.txt`](data/blocklist.txt) holds common passwords of 15 or more characters. Its header names source, version, hash and license. To update it, change the source in [`scripts/build-blocklist.mjs`](scripts/build-blocklist.mjs), run it, and put the printed hash into `src/blocklist.ts`. A Host replaces the list with the `blocklist` option.
