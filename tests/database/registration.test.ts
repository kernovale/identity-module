// The whole way with real parts: API use cases, PostgreSQL, cryptography, worker, SMTP.
import { spawn, type ChildProcess } from "node:child_process";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { checkConfiguration, createIdentity, type IdentityConfigurationInput } from "../../packages/identity-core/dist/index.js";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { createMailWorker, createNodeSecurity, createSmtpSender, type WorkerEvent } from "../../packages/identity-node/src/index.js";
import { createSmtpServer, readMail, type TestSmtpServer } from "../../packages/identity-node/test/smtp-server.js";
import { at, newKey, newSigningKey } from "../../packages/identity-node/test/support.js";
import type { IdentityPersistence } from "../../packages/identity-prisma/src/index.js";
import { clear, CONTEXT, createDatabase, DONE, INVALID, type TestDatabase } from "../../packages/identity-prisma/test/support.js";
import { endLeases, enqueue, FAST, row, rows } from "./support.js";

let db: TestDatabase;
let persistence: IdentityPersistence;
let smtp: TestSmtpServer;
const children: ChildProcess[] = [];
beforeAll(async () => { db = await createDatabase(); persistence = db.replica(); });
afterEach(async () => { for (const child of children.splice(0)) child.kill("SIGKILL"); await smtp.close(); await clear(db); });
afterAll(async () => { await db.close(); });

const outboxKey = newKey("o1");
const keys = { outbox: [outboxKey], rateLimit: [newKey("r1")], accessToken: [newSigningKey("a1")], emailCode: [newKey("c1")] };
const EMAIL = "Owner@example.test";
const PASSWORD = "violet harbour lantern";

async function start(verification: NonNullable<IdentityConfigurationInput["verification"]>) {
  smtp = await createSmtpServer();
  const input: IdentityConfigurationInput = { verification, mfa: { mode: "DISABLED" }, accessTokens: { issuer: "https://identity.example.test", audience: "product" }, productWords: ["Kernovale"], trustedProxies: "none", limits: { minimumAnswerMs: 100 } };
  let workerFingerprint = "";
  const identity = await createIdentity({ ...input, outbox: FAST }, (configuration) => {
    const security = createNodeSecurity(configuration, { keys });
    workerFingerprint = security.workerFingerprint;
    return { ...security, unitOfWork: persistence.unitOfWork, rateLimits: persistence.rateLimits, sessionAccess: persistence.sessionAccess, refusals: persistence.refusals, observe: () => undefined, checks: [...security.checks, persistence.check] };
  });
  const events: WorkerEvent[] = [];
  const worker = await createMailWorker(checkConfiguration({ ...input, outbox: FAST }), { queue: persistence.outbox, checks: [persistence.check], keys: keys.outbox, observe: (event) => { events.push(event); },
    mail: createSmtpSender({ host: "127.0.0.1", port: smtp.port, security: "NONE", sender: { name: "Kernovale", address: "no-reply@kernovale.test" } }) });
  // API and worker can be compared.
  expect(worker.fingerprint).toBe(workerFingerprint);
  return { identity, worker, events, text: () => readMail(at(smtp.mails, smtp.mails.length - 1).data).text };
}
const statuses = async () => (await db.query<{ status: string }>("SELECT status FROM identity.accounts")).map(({ status }) => status);

describe("registration to activation", () => {
  it("works with a link, whose proof is only in the fragment", async () => {
    const { identity, worker, events, text } = await start({ confirmationPage: "https://app.example.test/verify" });
    expect(await identity.authentication.register({ email: EMAIL, password: PASSWORD }, CONTEXT)).toEqual(DONE);
    // Nothing in the database can be read without a key.
    const stored = JSON.stringify(await rows(db)) + String((await rows(db))[0]?.payload_ciphertext?.toString("latin1"));
    expect(stored).not.toMatch(/owner|proof=/i);
    expect(await worker.runOnce()).toEqual(["DELIVERED"]);
    expect(at(smtp.mails, 0).to).toEqual([`<${EMAIL}>`]);
    const url = new URL(/https:\S+/.exec(text())?.[0] ?? "");
    const proofToken = url.hash.slice("#proof=".length);
    expect(proofToken).toMatch(/^[\w-]{43}$/);
    expect(url.origin + url.pathname + url.search).toBe("https://app.example.test/verify");
    expect(JSON.stringify(events)).not.toContain(proofToken);
    expect(await statuses()).toEqual(["PENDING_VERIFICATION"]);
    expect(await identity.emails.confirmVerification({ action: "CONFIRM_EXISTING_CREDENTIAL", proofToken, password: PASSWORD }, CONTEXT)).toEqual(DONE);
    expect(await statuses()).toEqual(["ACTIVE"]);
    expect(await identity.emails.confirmVerification({ action: "CONFIRM_EXISTING_CREDENTIAL", proofToken, password: PASSWORD }, CONTEXT)).toEqual(INVALID);
  });
  it("works with a code", async () => {
    const { identity, worker, text } = await start({ mode: "OTP" });
    expect(await identity.authentication.register({ email: EMAIL, password: PASSWORD }, CONTEXT)).toEqual(DONE);
    await worker.runOnce();
    const code = /^\d{6}$/m.exec(text())?.[0] ?? "";
    const wrong = code === "000000" ? "000001" : "000000";
    expect(await identity.emails.confirmVerification({ action: "CONFIRM_EXISTING_CREDENTIAL", email: EMAIL, code: wrong, password: PASSWORD }, CONTEXT)).toEqual(INVALID);
    expect(await identity.emails.confirmVerification({ action: "CONFIRM_EXISTING_CREDENTIAL", email: EMAIL, code, password: PASSWORD }, CONTEXT)).toEqual(DONE);
    expect(await statuses()).toEqual(["ACTIVE"]);
  });
  it.each([["a listed password", "PasswordPassword", "BLOCKLISTED"], ["a product word", "login-Kernovale", "TOO_PREDICTABLE"], ["the address", "owner@example.test1", "TOO_PREDICTABLE"]])("refuses %s", async (_, password, reason) => {
    const { identity } = await start({ mode: "OTP" });
    const result = await identity.authentication.register({ email: EMAIL, password }, CONTEXT);
    expect(JSON.stringify(result)).toContain(reason);
    expect(await statuses()).toEqual([]);
  });
});

describe("sessions with real tokens", () => {
  it("log in, refresh, and end with a mail when a used token comes back", async () => {
    const { identity, worker, text } = await start({ confirmationPage: "https://app.example.test/verify" });
    await identity.authentication.register({ email: EMAIL, password: PASSWORD }, CONTEXT);
    await worker.runOnce();
    await identity.emails.confirmVerification({ action: "CONFIRM_EXISTING_CREDENTIAL", proofToken: /#proof=([\w-]{43})/.exec(text())?.[1] ?? "", password: PASSWORD }, CONTEXT);
    const signedIn = await identity.authentication.login({ email: EMAIL, password: PASSWORD }, CONTEXT);
    if (!signedIn.ok || signedIn.value.kind !== "AUTHENTICATED") throw new Error("expected a login");
    const { accessToken, refreshToken, sessionId } = signedIn.value.session;
    expect(await identity.sessions.authenticate(accessToken)).toMatchObject({ ok: true, value: { sessionId } });
    const next = await identity.sessions.refresh({ refreshToken }, CONTEXT);
    if (!next.ok) throw new Error(next.error.code);
    const SESSION_INVALID = { ok: false, error: { code: "SESSION_INVALID" } };
    expect(await identity.sessions.refresh({ refreshToken }, CONTEXT)).toEqual(SESSION_INVALID);
    for (const token of [accessToken, next.value.accessToken]) expect(await identity.sessions.authenticate(token)).toEqual(SESSION_INVALID);
    expect(await worker.runOnce()).toEqual(["DELIVERED"]);
    expect(at(smtp.mails, 1).to).toEqual([`<${EMAIL}>`]);
    expect(text()).toMatch(/ended one of your sessions at Kernovale/);
    // A mail about a theft must not teach anybody to follow links.
    expect(text()).not.toMatch(/https?:/);
  });
  it("refuse the token of another product or environment, whose sessions are in the same database", async () => {
    const { identity, worker, text } = await start({ confirmationPage: "https://app.example.test/verify" });
    await identity.authentication.register({ email: EMAIL, password: PASSWORD }, CONTEXT);
    await worker.runOnce();
    await identity.emails.confirmVerification({ action: "CONFIRM_EXISTING_CREDENTIAL", proofToken: /#proof=([\w-]{43})/.exec(text())?.[1] ?? "", password: PASSWORD }, CONTEXT);
    const signedIn = await identity.authentication.login({ email: EMAIL, password: PASSWORD }, CONTEXT);
    if (!signedIn.ok || signedIn.value.kind !== "AUTHENTICATED") throw new Error("expected a login");
    const other = createNodeSecurity(checkConfiguration({ ...identity.configuration, accessTokens: { issuer: "https://identity.example.test", audience: "another" } } as IdentityConfigurationInput), { keys });
    expect(await other.accessTokens.verify(signedIn.value.session.accessToken)).toBeUndefined();
  });
});

describe("a worker process that ends", () => {
  async function run(): Promise<{ readonly child: ChildProcess; readonly lines: string[]; readonly ended: Promise<number | null> }> {
    const child = spawn(process.execPath, [fileURLToPath(new URL("worker-process.mjs", import.meta.url))], { stdio: ["ignore", "pipe", "inherit"],
      env: { ...process.env, WORKER_SETTINGS: JSON.stringify({ connectionString: db.url("runtime"), port: smtp.port, outbox: FAST, key: { ...outboxKey, key: Buffer.from(outboxKey.key).toString("hex") } }) } });
    children.push(child);
    const lines: string[] = [];
    child.stdout.on("data", (data: Buffer) => { lines.push(...data.toString().trim().split("\n")); });
    const ended = new Promise<number | null>((done) => { child.on("close", done); });
    await expect.poll(() => lines, { timeout: 10_000 }).toContain("STARTED");
    return { child, lines, ended };
  }
  const identifier = (index: number) => readMail(at(smtp.mails, index).data).headers.get("message-id");

  it("killed before the provider accepts: the next worker sends the mail", async () => {
    smtp = await createSmtpServer({ replies: { CONTENT: "HANG" } });
    const id = await enqueue(persistence, keys.outbox);
    const { child, ended } = await run();
    await expect.poll(() => smtp.commands.includes("DATA"), { timeout: 5000 }).toBe(true);
    child.kill("SIGKILL");
    await ended;
    expect((await row(db, id)).status).toBe("LEASED");
    smtp.replies = {};
    const next = await run();
    await expect.poll(() => next.lines, { timeout: 5000 }).toContain("DELIVERED");
    expect(await row(db, id)).toMatchObject({ status: "DELIVERED", attempt_count: 2 });
    expect(smtp.mails).toHaveLength(1);
  });
  it("killed after the provider accepts: the mail is sent again with the same message ID", async () => {
    smtp = await createSmtpServer();
    const id = await enqueue(persistence, keys.outbox);
    const session = await db.session();
    // The worker holds no lock while it sends. This one keeps it from writing the result.
    smtp.beforeAccept = async () => { await session.query("SELECT 1 FROM identity.outbox_messages FOR UPDATE"); };
    const { child, lines, ended } = await run();
    await expect.poll(() => smtp.mails.length, { timeout: 5000 }).toBe(1);
    await db.waiting(1);
    child.kill("SIGKILL");
    await ended;
    expect(lines).toEqual(["STARTED"]);
    smtp.beforeAccept = () => Promise.resolve();
    await session.query("ROLLBACK");
    await endLeases(db);
    const second = await run();
    await expect.poll(() => second.lines, { timeout: 5000 }).toContain("DELIVERED");
    expect(smtp.mails).toHaveLength(2);
    expect(identifier(0)).toContain(id);
    expect(identifier(1)).toBe(identifier(0));
    expect(await row(db, id)).toMatchObject({ status: "DELIVERED", attempt_count: 2 });
  });
  it("ends on SIGTERM after the delivery in progress", async () => {
    smtp = await createSmtpServer();
    const { child, lines, ended } = await run();
    smtp.beforeAccept = async () => { child.kill("SIGTERM"); await sleep(300); };
    const id = await enqueue(persistence, keys.outbox);
    expect(await ended).toBe(0);
    expect(lines).toEqual(["STARTED", "DELIVERED", "STOPPED"]);
    expect((await row(db, id)).status).toBe("DELIVERED");
  });
});
