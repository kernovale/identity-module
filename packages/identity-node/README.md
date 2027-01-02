# identity-node
Node.js adapters for the Identity Module: password hashing, blocklist, keys, message encryption, mail worker, SMTP. Needs Node.js 24.7.0 or later. TypeScript projects also need `@types/node`. `identity-core` is a peer dependency: install the same version of all identity packages.

## API process
`createNodeSecurity` gives Core everything except persistence. Call it inside the port factory:

```ts
let workerFingerprint; // for health checks
const identity = await createIdentity(settings, (configuration) => {
  const security = createNodeSecurity(configuration, { keys: { outbox, rateLimit, accessToken } }); // and emailCode in OTP mode
  workerFingerprint = security.workerFingerprint;
  return { ...security, unitOfWork: persistence.unitOfWork, rateLimits: persistence.rateLimits, sessionAccess: persistence.sessionAccess, refusals: persistence.refusals, checks: [...security.checks, persistence.check], observe };
});
```

Create it once per process, because its limit for parallel hashing holds for one object only.

## Worker process
```ts
const worker = await createMailWorker(checkConfiguration(settings), { queue: persistence.outbox, checks: [persistence.check], keys: outbox, mail: createSmtpSender(smtp), observe });
worker.start(); // later: await worker.stop()
```

`stop` waits for running deliveries. Allow at least 60 seconds before the process is killed, with the default limits, or mails can be sent twice.

Use the same settings and `outbox` keys as the API. Only the worker checks the mail settings, so an API process starts without them. In health checks, `worker.fingerprint` must equal `workerFingerprint` of `createNodeSecurity`.

- **Mail is delivered at least once.** A crash between sending and recording sends again, with the same `Message-ID`.
- `observe` gets fixed codes without addresses. Alert on `KEY_UNAVAILABLE`, `PAYLOAD_UNREADABLE`, `OUTBOX_UNAVAILABLE`, `INTERNAL_ERROR`, `UNRECORDED`, and many `RETRY`, `FAILED` or `EXPIRED`.
- `DELIVERED` means that the provider took the mail, not that it arrived.
- Update workers before the API when a release changes the message format.

## Keys
Each purpose has its own list: `outbox`, `rateLimit`, `accessToken` ([below](#signing-keys)), and `emailCode` in `OTP` mode. A key has an `id`, a `state`, 32 random bytes and a `check` value, which finds wrong bytes at startup. Create both once:

```ts
const key = randomBytes(32); // into the secret store
keyCheckValue(key); // next to the ID in the configuration, not secret
```

To rotate, first add the new key as `VERIFICATION_ONLY` everywhere, then make it `ACTIVE` and the old one `VERIFICATION_ONLY`. Remove the old one when nothing uses it any more: `outbox` after 24 hours, `emailCode` after one hour, `rateLimit` at once, where every limit then starts from zero. Keys have no end date, so a wrong clock cannot switch one off. Use `REVOKED` for a key that leaked: its waiting mails and codes stop working.

**In `OTP` mode, a missing code key reveals accounts.** When an instance has no usable key for a code, because the key was removed, revoked, or never reached that instance, confirmation answers 503 for that address and 400 for others. That shows pending addresses. While instances have different keys, it can also show active ones: a stranger registers the address first, and a 400 then means that it was taken. It lasts until the affected codes expire, or as long as the instances differ. So follow the order above, compare the `fingerprint` of all instances, and alert on `KEY_UNAVAILABLE`. The fingerprint shows missing and different keys, but not a different `state`, such as a key that only one instance has revoked. After a leak, block the confirmation route before the first instance revokes the key, and until 10 minutes after the last instance stopped using it for new codes.

### Signing keys
`accessToken` holds P-256 key pairs for ES256. The `ACTIVE` one is a private key in PEM (PKCS #8, without a password), the others are public keys in PEM (SPKI), and `check` is `signingKeyCheckValue(pem)`, the same for both halves. A key that only verifies needs `usableUntil`, which the database clock judges.

```sh
umask 077
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -out private.pem
openssl pkey -in private.pem -pubout -out public.pem
```

Move both into the secret store and delete the files. Two spellings of one pair have the same check value and are refused as duplicates.

To rotate without refusing a token that is still valid:
1. Give the new **public** key to every API instance as `VERIFICATION_ONLY`, with a `usableUntil` far enough ahead.
2. When all have it, make the new pair `ACTIVE` and the old public key `VERIFICATION_ONLY`. Its `usableUntil`: the end of this rollout, plus `accessTokens.lifetimeSeconds`, plus `sessions.idleTimeoutSeconds`, plus 5 seconds. With the defaults that is 35 minutes and 5 seconds after the rollout.
3. Remove the old key after that time.

The idle timeout is part of it for clients that were away. Their old token has expired, but while the key still verifies it, the answer is `ACCESS_TOKEN_EXPIRED`, and they refresh. Without the key it would be `SESSION_INVALID`, and they would ask the user to sign in although the session still lives. When the key ends, every session whose last token it signed has been idle for too long. The old key signs nothing in this time, and its tokens do not live longer.

After a leak, make a new pair `ACTIVE` and set the old public key to `REVOKED`, on every instance at once: the start refuses a list without an active key, and an instance without the new key refuses its tokens. The fingerprint does not show `state` or `usableUntil`, so check each instance yourself. Tokens of the old key are then refused with `SESSION_INVALID`. Sessions and refresh tokens do not depend on this key, but clients follow the answer and ask for a new login. Until the last instance has the change, whoever holds the key can act as any account with a live session whose ID they know. Product and environment never share a pair. The key must be in memory: a service that signs over the network is not supported.

## Mail
`createSmtpSender` needs TLS with a valid certificate (`IMPLICIT` or `STARTTLS`) and credentials. `NONE` works only for localhost. Only an answer that names the recipient as the reason ends the message: 5.1.1, 5.1.2, 5.1.3, 5.1.6 or 5.1.10, and 5.2.1 or 5.2.2 as the answer to the address. Everything else is tried again, also a refusal without such a code, because the sender or the account can be the cause. `template` replaces the English default texts, and any object with `send` and `check` replaces SMTP.

## Blocklist
[`data/blocklist.txt`](data/blocklist.txt) holds common passwords of 15 or more characters. Its header names source, version, hash and license. To update it, change the source in [`scripts/build-blocklist.mjs`](scripts/build-blocklist.mjs), run it, and put the printed hash into `src/blocklist.ts`. A Host replaces the list with the `blocklist` option.
