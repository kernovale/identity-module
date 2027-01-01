// Measures whether the time of an answer tells something about an address. A measurement, not a gate: run `pnpm measure:timing` on a quiet machine.
import { afterAll, beforeAll, expect, it } from "vitest";
import { createIdentity, type IdentityConfigurationInput } from "../../packages/identity-core/dist/index.js";
import { createNodeSecurity } from "../../packages/identity-node/src/index.js";
import { newKey } from "../../packages/identity-node/test/support.js";
import { closeAll, CONFIRM, post, REGISTER, RESEND, start } from "../../packages/identity-nestjs/test/support.js";
import { createDatabase, type TestDatabase } from "../../packages/identity-prisma/test/support.js";

const ROUNDS = Number(process.env["TIMING_ROUNDS"] ?? 100);
/** The shortest that is allowed. It must be longer than a hash takes here, or the table shows the difference again. */
const MINIMUM = Number(process.env["TIMING_MINIMUM"] ?? 100);
const WARM_UP = 20;
const PASSWORD = "violet harbour lantern";
const KINDS = ["unknown", "pending", "active", "suspended"] as const;
type Kind = (typeof KINDS)[number];

let db: TestDatabase;
beforeAll(async () => { db = await createDatabase(); });
afterAll(async () => { await closeAll(); await db.close(); });

const quantile = (values: readonly number[], q: number) => [...values].sort((a, b) => a - b)[Math.floor(q * (values.length - 1))] ?? NaN;
/** Chance that one answer of `a` took longer than one of `b`. 0.5 means that a single answer tells nothing. */
const separation = (a: readonly number[], b: readonly number[]) => a.reduce((sum, x) => sum + b.reduce((n, y) => n + (x > y ? 1 : x === y ? 0.5 : 0), 0), 0) / (a.length * b.length);

it("measures", { timeout: 900_000 }, async () => {
  const keys = { outbox: [newKey("o1")], rateLimit: [newKey("r1")], emailCode: [newKey("c1")] };
  const persistence = db.replica();
  const open = async (verification: NonNullable<IdentityConfigurationInput["verification"]>) => (await start(await createIdentity(
    { verification, productWords: ["Kernovale"], trustedProxies: "none", limits: { minimumAnswerMs: MINIMUM } }, (configuration) => {
      const security = createNodeSecurity(configuration, { keys });
      return { ...security, unitOfWork: persistence.unitOfWork, rateLimits: persistence.rateLimits, observe: () => undefined, checks: [...security.checks, persistence.check] };
    }))).port;
  const [link, otp] = [await open({ confirmationPage: "https://app.example.test/verify" }), await open({ mode: "OTP" })];
  const forget = () => db.query("DELETE FROM identity.rate_limit_buckets");
  const forgetAll = async () => { await forget(); await db.query("DELETE FROM identity.rate_limit_attempts"); };
  let fresh = 0;

  const only = process.env["TIMING_ONLY"];
  async function measure(name: string, port: number, path: string, expected: number, body: (email: string) => unknown, { rounds = ROUNDS, before }: { rounds?: number; before?: (kind: Kind, email: string) => Promise<void> } = {}) {
    if (only !== undefined && only !== name) return [];
    for (const kind of KINDS.slice(1)) {
      await forgetAll();
      expect((await post(port, REGISTER, { email: `${kind}@${name}.test`, password: PASSWORD })).status).toBe(202);
      if (kind !== "pending") await db.query("UPDATE identity.accounts a SET status = $2, activated_at = now() FROM identity.account_email_claims c WHERE c.account_id = a.account_id AND c.normalized_email = $1", [`${kind}@${name}.test`.toUpperCase(), kind.toUpperCase()]);
      if (kind !== "pending") await db.query("UPDATE identity.account_email_claims SET verified_at = now(), expires_at = NULL WHERE normalized_email = $1", [`${kind}@${name}.test`.toUpperCase()]);
    }
    const times: Record<Kind, number[]> = { unknown: [], pending: [], active: [], suspended: [] };
    for (let round = 0; round < rounds + WARM_UP; round++) {
      await forgetAll();
      // Attempts at a code would end it after five rounds.
      await db.query("UPDATE identity.security_action_tokens SET attempt_count = 0 WHERE attempt_count > 0");
      // Another first one each time.
      for (const kind of KINDS.map((_, i) => KINDS[(i + round) % KINDS.length] ?? "unknown")) {
        const email = kind === "unknown" ? `unknown${String(fresh++)}@${name}.test` : `${kind}@${name}.test`;
        await before?.(kind, email);
        const started = performance.now();
        const { status } = await post(port, path, body(email));
        const elapsed = performance.now() - started;
        expect(status).toBe(expected);
        if (round >= WARM_UP) times[kind].push(elapsed);
      }
    }
    return KINDS.map((kind) => ({ request: name, address: kind, median: quantile(times[kind], 0.5).toFixed(2), p10: quantile(times[kind], 0.1).toFixed(2), p90: quantile(times[kind], 0.9).toFixed(2),
      separation: kind === "unknown" ? "" : separation(times[kind], times.unknown).toFixed(2) }));
  }
  console.table([
    ...await measure("register", link, REGISTER, 202, (email) => ({ email, password: PASSWORD })),
    // The same again within a minute, so that no email is allowed any more.
    ...await measure("register-again", link, REGISTER, 202, (email) => ({ email, password: PASSWORD }), { before: async (kind, email) => {
      await post(link, REGISTER, { email, password: PASSWORD });
      // The same preparation for every kind, or the database would be warmer for one of them.
      const spare = `spare${String(fresh++)}@register-again.test`;
      await post(link, REGISTER, { email: spare, password: PASSWORD });
      await db.query("DELETE FROM identity.accounts a USING identity.account_email_claims c WHERE c.account_id = a.account_id AND c.normalized_email = $1", [(kind === "unknown" ? email : spare).toUpperCase()]);
      await forget();
    } }),
    ...await measure("resend", link, RESEND, 202, (email) => ({ email })),
    ...await measure("wrong-code", otp, CONFIRM, 400, (email) => ({ verificationAction: "CONFIRM_EXISTING_CREDENTIAL", email, code: "000000", password: PASSWORD })),
  ]);
});
