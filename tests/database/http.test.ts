// The accepted HTTP contract (A6) with everything real: Express, Core, Argon2id, PostgreSQL, worker.
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { checkConfiguration, createIdentity, type IdentityConfigurationInput } from "../../packages/identity-core/dist/index.js";
import { createMailWorker, createNodeSecurity, type KeyDefinition } from "../../packages/identity-node/src/index.js";
import { newKey, newSigningKey } from "../../packages/identity-node/test/support.js";
import { closeAll, CONFIRM, post, REGISTER, RESEND, start, type Answer } from "../../packages/identity-nestjs/test/support.js";
import type { IdentityPersistence } from "../../packages/identity-prisma/src/index.js";
import { admin } from "../../packages/identity-prisma/test/server.js";
import { clear, createDatabase, type TestDatabase } from "../../packages/identity-prisma/test/support.js";
import { FAST, TestSender } from "./support.js";

let db: TestDatabase;
let persistence: IdentityPersistence;
beforeAll(async () => { db = await createDatabase(); persistence = db.replica(); });
afterEach(async () => { await closeAll(); await clear(db); });
afterAll(async () => { await db.close(); });

const PASSWORD = "violet harbour lantern";
const OTHER = "copper meadow telescope";
const LINK: IdentityConfigurationInput = { verification: { confirmationPage: "https://app.example.test/verify" }, mfa: { mode: "DISABLED" }, accessTokens: { issuer: "https://identity.example.test", audience: "product" }, productWords: ["Kernovale"], trustedProxies: ["127.0.0.1"], outbox: FAST, limits: { minimumAnswerMs: 100 } };
const CODE: IdentityConfigurationInput = { ...LINK, verification: { mode: "OTP" } };
const ring = { outbox: [newKey("o1")], rateLimit: [newKey("r1")], accessToken: [newSigningKey("a1")], emailCode: [newKey("c1")] };

async function open(input: IdentityConfigurationInput, emailCode: readonly KeyDefinition[] = ring.emailCode) {
  const identity = await createIdentity(input, (configuration) => {
    const security = createNodeSecurity(configuration, { keys: { ...ring, emailCode } });
    return { ...security, unitOfWork: persistence.unitOfWork, rateLimits: persistence.rateLimits, sessionAccess: persistence.sessionAccess, refusals: persistence.refusals, observe: () => undefined, checks: [...security.checks, persistence.check] };
  });
  const sender = new TestSender();
  const worker = await createMailWorker(checkConfiguration(input), { queue: persistence.outbox, keys: ring.outbox, checks: [], mail: sender });
  const { port, events } = await start(identity);
  let client = 0;
  /** Every request comes from another address, unless one is given. */
  const call = (path: string, body: unknown, ip = `198.51.${String(100 + (client >> 8))}.${String(client++ & 255)}`) => post(port, path, body, { "x-forwarded-for": ip });
  return {
    call, events,
    register: (email: string, password = PASSWORD, ip?: string) => call(REGISTER, { email, password }, ip),
    resend: (email: string, ip?: string) => call(RESEND, { email }, ip),
    confirm: (body: object) => call(CONFIRM, { verificationAction: "CONFIRM_EXISTING_CREDENTIAL", ...body }),
    restart: (body: object) => call(CONFIRM, { verificationAction: "RESTART_REGISTRATION", ...body }),
    /** Delivers everything that waits. The proof in the last mail to this address. */
    proof: async (email: string): Promise<string> => {
      while ((await worker.runOnce()).length > 0);
      const mail = sender.sent.filter(({ content }) => content.to === email).at(-1)?.content;
      if (mail?.type !== "EMAIL_VERIFICATION") throw new Error("no proof was sent");
      return "code" in mail ? mail.code : new URL(mail.link).hash.slice("#proof=".length);
    },
  };
}
const statusOf = async (email: string) => (await db.query<{ status: string }>("SELECT a.status FROM identity.accounts a JOIN identity.account_email_claims e USING (account_id) WHERE lower(e.normalized_email) = lower($1) ORDER BY a.created_at DESC", [email]))[0]?.status;
/** What a client can compare. Only the time and the trace ID may differ. */
const visible = ({ status, headers, text }: Answer) => JSON.stringify({ status, headers: { ...headers, date: "" }, text: text.replace(/"traceId":"[^"]+"/, "") });
const code = (answer: Answer) => [answer.status, answer.json["code"]];
const reasons = (answer: Answer) => (answer.json["errors"] as { reason: string }[] | undefined)?.map(({ reason }) => reason);

it("no answer about an address comes before the minimum time, whatever the address is", async () => {
  const { register, resend } = await open({ ...LINK, limits: { minimumAnswerMs: 400 } });
  await register("owner@example.test");
  const time = async (call: () => Promise<Answer>) => { const started = performance.now(); expect((await call()).status).toBe(202); return performance.now() - started; };
  for (const email of ["owner@example.test", "nobody@example.test"]) {
    expect(await time(() => register(email))).toBeGreaterThanOrEqual(400);
    expect(await time(() => resend(email))).toBeGreaterThanOrEqual(400);
  }
});

describe("LINK mode", () => {
  it("register, confirm with the original password, never twice", async () => {
    const { register, confirm, proof } = await open(LINK);
    expect((await register("owner@example.test")).status).toBe(202);
    const proofToken = await proof("owner@example.test");
    expect(await statusOf("owner@example.test")).toBe("PENDING_VERIFICATION");
    expect(code(await confirm({ proofToken, password: OTHER }))).toEqual([400, "AUTHENTICATION_FAILED"]);
    expect((await confirm({ proofToken, password: PASSWORD })).status).toBe(204);
    expect(await statusOf("owner@example.test")).toBe("ACTIVE");
    expect(code(await confirm({ proofToken, password: PASSWORD }))).toEqual([400, "INVALID_CHALLENGE"]);
  });
  it("the owner of the mailbox can replace the password that a stranger registered", async () => {
    const { register, restart, proof } = await open(LINK);
    await register("owner@example.test", "the password of a stranger");
    const proofToken = await proof("owner@example.test");
    expect(reasons(await restart({ proofToken, newPassword: "owner@example.test1" }))).toEqual(["TOO_PREDICTABLE"]);
    expect((await restart({ proofToken, newPassword: PASSWORD })).status).toBe(204);
    expect(await statusOf("owner@example.test")).toBe("ACTIVE");
  });
  it("a resend ends the earlier link", async () => {
    const { register, resend, confirm, proof } = await open(LINK);
    await register("owner@example.test");
    const first = await proof("owner@example.test");
    // A refused one, in the first minute, leaves it alone.
    expect((await resend("owner@example.test")).status).toBe(202);
    expect(await proof("owner@example.test")).toBe(first);
    await db.query("UPDATE identity.rate_limit_attempts SET attempted_at = ARRAY(SELECT t - interval '61 seconds' FROM unnest(attempted_at) t)");
    expect((await resend("owner@example.test")).status).toBe(202);
    const second = await proof("owner@example.test");
    expect(second).not.toBe(first);
    expect(code(await confirm({ proofToken: first, password: PASSWORD }))).toEqual([400, "INVALID_CHALLENGE"]);
    expect((await confirm({ proofToken: second, password: PASSWORD })).status).toBe(204);
  });
  it("five wrong passwords end the proof", async () => {
    const { register, confirm, proof } = await open(LINK);
    await register("owner@example.test");
    const proofToken = await proof("owner@example.test");
    for (let i = 0; i < 5; i++) expect(code(await confirm({ proofToken, password: OTHER }))).toEqual([400, "AUTHENTICATION_FAILED"]);
    expect(code(await confirm({ proofToken, password: PASSWORD }))).toEqual([400, "INVALID_CHALLENGE"]);
    expect(await statusOf("owner@example.test")).toBe("PENDING_VERIFICATION");
  });
  it("refuses a code", async () => {
    const { confirm } = await open(LINK);
    const answer = await confirm({ email: "owner@example.test", code: "123456", password: PASSWORD });
    expect(answer.json["errors"]).toEqual([{ field: "code", reason: "WRONG_MODE" }]);
  });
});

describe("OTP mode", () => {
  it("register and confirm with the code", async () => {
    const { register, confirm, proof } = await open(CODE);
    await register("owner@example.test");
    const value = await proof("owner@example.test");
    const wrong = value === "000000" ? "000001" : "000000";
    expect(code(await confirm({ email: "owner@example.test", code: wrong, password: PASSWORD }))).toEqual([400, "INVALID_CHALLENGE"]);
    expect((await confirm({ email: "OWNER@example.test", code: value, password: PASSWORD })).status).toBe(204);
    expect(await statusOf("owner@example.test")).toBe("ACTIVE");
  });
  it("a wrong code gets the same answer for a pending and an unknown address, also when the new password holds the address", async () => {
    const { register, confirm, restart, proof } = await open(CODE);
    await register("owner@example.test");
    const value = await proof("owner@example.test");
    const wrong = value === "000000" ? "000001" : "000000";
    for (const send of [(email: string) => confirm({ email, code: wrong, password: PASSWORD }), (email: string) => restart({ email, code: wrong, newPassword: `${email}1` })]) {
      const [known, unknown] = [await send("owner@example.test"), await send("nobody@example.test")];
      expect(code(known)).toEqual([400, "INVALID_CHALLENGE"]);
      expect(visible(known)).toBe(visible(unknown));
    }
  });
  it("refuses a link proof and a malformed code", async () => {
    const { confirm } = await open(CODE);
    expect((await confirm({ proofToken: "x".repeat(43), password: PASSWORD })).json["errors"]).toEqual([{ field: "proofToken", reason: "WRONG_MODE" }]);
    expect((await confirm({ email: "owner@example.test", code: "12345x", password: PASSWORD })).json["errors"]).toEqual([{ field: "code", reason: "MALFORMED" }]);
  });
});

it.each([["LINK", LINK], ["OTP", CODE]])("%s: register and resend answer the same for every kind of address", async (_, input) => {
  const { register, resend, confirm, proof } = await open(input);
  const activate = async (email: string) => {
    await register(email);
    const value = await proof(email);
    expect((await confirm(input === LINK ? { proofToken: value, password: PASSWORD } : { email, code: value, password: PASSWORD })).status).toBe(204);
  };
  await register("pending@example.test");
  await activate("active@example.test");
  await activate("suspended@example.test");
  await db.query("UPDATE identity.accounts SET status = 'SUSPENDED' WHERE account_id = (SELECT account_id FROM identity.account_email_claims WHERE normalized_email ILIKE 'suspended@%')");
  const kinds = ["unknown", "pending", "active", "suspended"];
  const answers = { register: [] as string[], resend: [] as string[] };
  for (const kind of kinds) {
    answers.resend.push(visible(await resend(`${kind}@example.test`)));
    answers.register.push(visible(await register(`${kind}@example.test`)));
  }
  expect(new Set([...answers.resend, ...answers.register]).size).toBe(1);
  expect(answers.resend[0]).toContain('"status":202');
  expect(await statusOf("suspended@example.test")).toBe("SUSPENDED");
});

describe("passwords at the boundary", () => {
  it.each([["14", "k".repeat(6) + "abcdefgh", ["TOO_SHORT"]], ["15", "kjhgfds abcdefg", undefined], ["128", "ab cd".repeat(25) + "xyz", undefined], ["129", "ab cd".repeat(25) + "wxyz", ["TOO_LONG"]],
    ["15 characters that are 30 before normalization", "a\u0301".repeat(7) + "e\u0301 \u{1f600}iuytr", undefined], ["2048", "x".repeat(2048), ["TOO_LONG"]], ["2049", "x".repeat(2049), ["MALFORMED"]], ["a listed password", "PasswordPassword", ["BLOCKLISTED"]]])("%s", async (_, password, expected) => {
    const { register } = await open(LINK);
    const answer = await register("owner@example.test", password);
    expect(answer.status).toBe(expected ? 400 : 202);
    expect(reasons(answer)).toEqual(expected);
  });
});

describe("limits", () => {
  it("count per client behind the proxy", async () => {
    const { register, resend } = await open({ ...LINK, limits: { registrationsPerIpPer15Minutes: 2, resendsPerIpPer15Minutes: 1 } });
    const from = (ip: string) => register(`${Math.random().toString(36).slice(2)}@example.test`, PASSWORD, ip);
    expect([(await from("203.0.113.1")).status, (await from("203.0.113.1")).status]).toEqual([202, 202]);
    const refused = await from("203.0.113.1");
    expect(code(refused)).toEqual([429, "RATE_LIMIT_EXCEEDED"]);
    expect(Number(refused.headers["retry-after"])).toBeGreaterThan(0);
    expect(Number(refused.headers["retry-after"])).toBeLessThanOrEqual(900);
    // An address that the client adds itself changes nothing.
    expect((await from("9.9.9.9, 203.0.113.1")).status).toBe(429);
    expect((await from("203.0.113.2")).status).toBe(202);
    expect([(await resend("a@example.test", "203.0.113.1")).status, (await resend("b@example.test", "203.0.113.1")).status]).toEqual([202, 429]);
    expect(await db.query("SELECT count(*)::integer AS n FROM identity.accounts")).toEqual([{ n: 3 }]);
  });
  it("a refused client does not take a place in the queue for hashing", async () => {
    const { register } = await open({ ...LINK, hashing: { concurrency: 1, queueLength: 0 }, limits: { registrationsPerIpPer15Minutes: 1 } });
    expect((await register("first@example.test", PASSWORD, "203.0.113.1")).status).toBe(202);
    // If both were hashed, there would be no place for one of them, and it would get 503.
    const both = await Promise.all([register("second@example.test", PASSWORD, "203.0.113.2"), register("third@example.test", PASSWORD, "203.0.113.1")]);
    expect(both.map(({ status }) => status)).toEqual([202, 429]);
  });
  it("the limit of a recipient shows nowhere", async () => {
    const { register, resend } = await open(LINK);
    await register("owner@example.test");
    const answers = [];
    for (let i = 0; i < 3; i++) answers.push(visible(await resend("owner@example.test")));
    expect(new Set(answers).size).toBe(1);
    expect(answers[0]).toContain('"status":202');
  });
});

describe("503", () => {
  it("while the database is away, for every route and every address, and works again afterwards", async () => {
    const { register, resend, confirm, events } = await open(LINK);
    await register("owner@example.test");
    await admin(`ALTER DATABASE ${db.name} ALLOW_CONNECTIONS false`);
    try {
      await admin(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '${db.name}'`);
      const answers = [await register("owner@example.test"), await register("nobody@example.test"), await resend("owner@example.test"), await resend("nobody@example.test"), await confirm({ proofToken: "x".repeat(43), password: PASSWORD })];
      for (const answer of answers) expect(code(answer)).toEqual([503, "IDENTITY_UNAVAILABLE"]);
      expect(new Set(answers.map(visible)).size).toBe(1);
      expect(events.map((event) => event.code)).toEqual(Array(5).fill("IDENTITY_UNAVAILABLE"));
      expect(JSON.stringify(events)).not.toMatch(/example|password|postgres/i);
    } finally {
      await admin(`ALTER DATABASE ${db.name} ALLOW_CONNECTIONS true`);
    }
    expect((await register("later@example.test")).status).toBe(202);
  });
  it("when more requests wait for a password hash than the queue holds, without using up an email", async () => {
    const { register } = await open({ ...LINK, hashing: { concurrency: 1, queueLength: 1 } });
    const answers = await Promise.all(Array.from({ length: 8 }, (_, i) => register(`user${String(i)}@example.test`)));
    const statuses = answers.map(({ status }) => status);
    expect(statuses).toContain(202);
    expect(statuses).toContain(503);
    expect(statuses.every((status) => status === 202 || status === 503)).toBe(true);
    const failed = statuses.indexOf(503);
    expect((await register(`user${String(failed)}@example.test`)).status).toBe(202);
    expect(await statusOf(`user${String(failed)}@example.test`)).toBe("PENDING_VERIFICATION");
    expect((await db.query("SELECT 1 FROM identity.outbox_messages")).length).toBe(statuses.filter((status) => status === 202).length + 1);
  });
});
