// Measures whether the time of a refused login tells something about an address. A measurement, not a gate: run `pnpm measure:timing` on a quiet machine.
import { afterAll, beforeAll, expect, it } from "vitest";
import { createIdentity } from "../../packages/identity-core/dist/index.js";
import { createNodeSecurity } from "../../packages/identity-node/src/index.js";
import { newKey, newSigningKey } from "../../packages/identity-node/test/support.js";
import { createDatabase, type TestDatabase } from "../../packages/identity-prisma/test/support.js";
import { quantile, separation } from "./statistics.js";

const ROUNDS = Number(process.env["TIMING_ROUNDS"] ?? 40);
const PASSWORD = "violet harbour lantern";
/** `control` is unknown as well. How far it is from 0.5 shows the noise. */
const KINDS = ["unknown", "control", "pending", "active", "suspended", "locked"] as const;
type Kind = (typeof KINDS)[number];

let db: TestDatabase;
beforeAll(async () => { db = await createDatabase(); });
afterAll(() => db.close());

it("measures", { timeout: 900_000 }, async () => {
  const persistence = db.replica();
  let fixed = true;
  // The whole answer takes longer than its minimum, so only the fixed time of the database work can hide anything.
  const identity = await createIdentity({ verification: { confirmationPage: "https://app.example.test/verify" }, mfa: { mode: "DISABLED" }, accessTokens: { issuer: "https://identity.example.test", audience: "product" }, productWords: ["Kernovale"], trustedProxies: "none",
    limits: { minimumAnswerMs: 100, minimumDatabaseMs: 100 } }, (configuration) => {
    const security = createNodeSecurity(configuration, { keys: { outbox: [newKey("o1")], rateLimit: [newKey("r1")], accessToken: [newSigningKey("a1")] } });
    return { ...security, runtime: { ...security.runtime, delay: (ms) => (fixed ? security.runtime.delay(ms) : Promise.resolve()) },
      unitOfWork: persistence.unitOfWork, rateLimits: persistence.rateLimits, sessionAccess: persistence.sessionAccess, refusals: persistence.refusals, observe: () => undefined, checks: [...security.checks, persistence.check] };
  });
  const context = { ipAddress: "192.0.2.1" };
  const forget = () => db.query("DELETE FROM identity.rate_limit_buckets");
  for (const kind of KINDS.slice(2)) {
    await forget();
    expect(await identity.authentication.register({ email: `${kind}@example.test`, password: PASSWORD }, context)).toMatchObject({ ok: true });
  }
  const where = "account_id IN (SELECT account_id FROM identity.account_email_claims WHERE normalized_email = ANY ($1))";
  await db.query(`UPDATE identity.accounts SET status = 'ACTIVE', activated_at = now() WHERE ${where}`, [["ACTIVE@EXAMPLE.TEST", "LOCKED@EXAMPLE.TEST"]]);
  await db.query(`UPDATE identity.accounts SET status = 'SUSPENDED', activated_at = now() WHERE ${where}`, [["SUSPENDED@EXAMPLE.TEST"]]);
  await db.query(`INSERT INTO identity.authentication_lockouts (lockout_id, account_id, category, lock_level, locked_until, updated_at) SELECT gen_random_uuid(), account_id, 'PASSWORD', 5, now() + interval '1 day', now() FROM identity.accounts WHERE ${where}`, [["LOCKED@EXAMPLE.TEST"]]);

  let fresh = 0;
  const measure = async (rounds: number) => {
    const times: Record<Kind, number[]> = { unknown: [], control: [], pending: [], active: [], suspended: [], locked: [] };
    for (let round = -5; round < rounds; round++) {
      await forget();
      await db.query("UPDATE identity.authentication_lockouts SET recent_failures = '{}' WHERE locked_until IS NULL");
      // In random order, because an answer also depends on the one before it.
      for (const kind of KINDS.map((name) => ({ name, place: Math.random() })).sort((a, b) => a.place - b.place).map(({ name }) => name)) {
        const email = kind === "unknown" || kind === "control" ? `nobody${String(fresh++)}@example.test` : `${kind}@example.test`;
        const started = performance.now();
        const result = await identity.authentication.login({ email, password: "a wrong long password" }, context);
        const elapsed = performance.now() - started;
        expect(result).toEqual({ ok: false, error: { code: "AUTHENTICATION_FAILED" } });
        if (round >= 0) times[kind].push(elapsed);
      }
    }
    return KINDS.slice(1).map((kind) => ({ fixed, account: kind, median: quantile(times[kind], 0.5).toFixed(2), unknown: quantile(times.unknown, 0.5).toFixed(2), separation: separation(times[kind], times.unknown).toFixed(2) }));
  };
  const withTime = await measure(ROUNDS);
  fixed = false;
  console.table([...await measure(ROUNDS), ...withTime]);
});
