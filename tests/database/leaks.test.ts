// SEC-005: where secrets and personal data end up, searched in every column, event and answer.
import { afterAll, afterEach, beforeAll, expect, it, vi } from "vitest";
import { checkConfiguration, createIdentity, type IdentityConfigurationInput } from "../../packages/identity-core/dist/index.js";
import { createMailWorker, createNodeSecurity } from "../../packages/identity-node/src/index.js";
import { newKey, newSigningKey } from "../../packages/identity-node/test/support.js";
import { closeAll, CONFIRM, post, REGISTER, RESEND, start, type Answer } from "../../packages/identity-nestjs/test/support.js";
import { clear, clearLimits, createDatabase, server, type TestDatabase } from "../../packages/identity-prisma/test/support.js";
import { due, FAST, fail, TestSender } from "./support.js";

let db: TestDatabase;
beforeAll(async () => { db = await createDatabase(); });
afterEach(async () => { vi.restoreAllMocks(); await closeAll(); await db.closeReplicas(); await clear(db); });
afterAll(async () => { await db.close(); });

const EMAIL = "Quentin.Marlowe@example.test";
const PASSWORD = "violet harbour lantern";
const STRANGER = "copper meadow telescope";
const IP = "198.51.100.77";

/** Names of the secrets that a text holds, in any case, as text or as the bytes of a bytea column. */
function search(text: string, secrets: Readonly<Record<string, string>>): string[] {
  const decoded = text.replace(/\\x([0-9a-f]+)/g, (_, hex: string) => Buffer.from(hex, "hex").toString("latin1"));
  return Object.entries(secrets).filter(([, value]) => (/^\d{6}$/.test(value)
    // Six digits also appear by chance in hex and in fractions of a second.
    ? new RegExp(`(?<![0-9a-f.])${value}(?![0-9a-f])`, "i").test(`${text}\n${decoded}`)
    : `${text}\n${decoded}`.toLowerCase().includes(value.toLowerCase()))).map(([name]) => name);
}
async function searchDatabase(secrets: Readonly<Record<string, string>>): Promise<Record<string, string[]>> {
  const found: Record<string, string[]> = {};
  const tables = await db.query<{ name: string }>("SELECT tablename AS name FROM pg_tables WHERE schemaname = 'identity' ORDER BY 1");
  expect(tables.length).toBeGreaterThan(12);
  for (const { name } of tables) {
    for (const { row } of await db.query<{ row: Record<string, unknown> }>(`SELECT to_jsonb(t) AS row FROM identity.${name} t`)) {
      for (const [column, value] of Object.entries(row)) {
        const names = search(typeof value === "string" ? value : JSON.stringify(value), secrets);
        if (names.length > 0) found[`${name}.${column}`] = names;
      }
    }
  }
  return found;
}

it.each(["LINK", "OTP"] as const)("only the three address columns hold anything readable, and no event or answer does, in %s mode", async (mode) => {
  const output = [vi.spyOn(process.stdout, "write"), vi.spyOn(process.stderr, "write"), ...(["log", "info", "warn", "error", "debug"] as const).map((name) => vi.spyOn(console, name))];
  const input: IdentityConfigurationInput = { verification: mode === "OTP" ? { mode } : { confirmationPage: "https://app.example.test/verify" }, mfa: { mode: "DISABLED" }, accessTokens: { issuer: "https://identity.example.test", audience: "product" }, productWords: ["Kernovale"], trustedProxies: ["127.0.0.1"], outbox: FAST, limits: { minimumAnswerMs: 100 } };
  const keys = { outbox: [newKey("o1")], rateLimit: [newKey("r1")], accessToken: [newSigningKey("a1")], emailCode: [newKey("c1")] };
  const persistence = db.replica();
  const events: unknown[] = [];
  const observe = (event: unknown) => { events.push(event); };
  const identity = await createIdentity(input, (configuration) => {
    const security = createNodeSecurity(configuration, { keys });
    return { ...security, unitOfWork: persistence.unitOfWork, rateLimits: persistence.rateLimits, sessionAccess: persistence.sessionAccess, refusals: persistence.refusals, observe, checks: [...security.checks, persistence.check] };
  });
  const sender = new TestSender();
  const worker = await createMailWorker(checkConfiguration(input), { queue: persistence.outbox, keys: keys.outbox, checks: [], mail: sender, observe });
  const { port, events: http } = await start(identity);
  const answers: Answer[] = [];
  const call = async (path: string, body: unknown): Promise<number> => {
    const answer = await post(port, path, body, { "x-forwarded-for": IP });
    answers.push(answer);
    return answer.status;
  };
  const proof = () => {
    const mail = sender.sent.at(-1)?.content;
    if (mail?.type !== "EMAIL_VERIFICATION") throw new Error("no proof");
    return "code" in mail ? { email: EMAIL, code: mail.code } : { proofToken: new URL(mail.link).hash.slice("#proof=".length) };
  };
  const secretOf = (value: ReturnType<typeof proof>) => "code" in value ? value.code : value.proofToken;
  const known: Record<string, string> = { email: EMAIL, password: PASSWORD, stranger: STRANGER, ip: IP, database: server.password };
  const ADDRESSES = { "account_email_claims.normalized_email": ["email"], "account_email_claims.original_email": ["email"], "security_action_tokens.target_normalized_email": ["email"] };

  // The search itself works.
  expect(search(`{"a":"\\x${Buffer.from(PASSWORD).toString("hex")}"}`, known)).toEqual(["password"]);
  expect(search('{"a":"code 123456","b":"2027-01-01T00:00:00.654321+00:00"}', { a: "123456", b: "654321" })).toEqual(["a"]);

  expect(await call(REGISTER, { email: EMAIL, password: STRANGER })).toBe(202);
  // While the mail waits.
  expect(await searchDatabase(known)).toEqual(ADDRESSES);
  // A provider that quotes the address in its refusal.
  sender.answer = fail;
  expect(await worker.runOnce()).toEqual(["RETRY"]);
  sender.answer = () => Promise.resolve();
  await due(db);
  expect(await worker.runOnce()).toEqual(["DELIVERED"]);
  known["proof"] = secretOf(proof());
  const credential = (password: string, used = proof()) => ({ verificationAction: "CONFIRM_EXISTING_CREDENTIAL", ...used, password });
  expect(await call(REGISTER, { email: EMAIL, password: PASSWORD })).toBe(202);
  expect(await call(REGISTER, `{"email":"${EMAIL}","password":"${PASSWORD}"`)).toBe(400);
  expect(await call(REGISTER, { email: EMAIL, password: PASSWORD, [PASSWORD]: EMAIL })).toBe(400);
  expect(await call(REGISTER, { email: EMAIL, password: "a" + EMAIL })).toBe(400);
  expect(await call(CONFIRM, credential(PASSWORD))).toBe(400);
  expect(await call(CONFIRM, credential(PASSWORD, mode === "OTP" ? { email: EMAIL, code: known["proof"] === "000000" ? "000001" : "000000" } : { proofToken: "A".repeat(43) }))).toBe(400);

  // PostgreSQL refuses a statement that carries the address.
  const role = `${server.id}_runtime`;
  await clearLimits(db);
  await db.query(`REVOKE INSERT ON identity.security_action_tokens FROM ${role}`);
  try { expect(await call(RESEND, { email: EMAIL })).toBe(500); } finally { await db.query(`GRANT INSERT ON identity.security_action_tokens TO ${role}`); }

  await clearLimits(db);
  expect(await call(RESEND, { email: EMAIL })).toBe(202);
  await worker.runOnce();
  known["second proof"] = secretOf(proof());
  expect(await call(CONFIRM, { verificationAction: "RESTART_REGISTRATION", ...proof(), newPassword: PASSWORD })).toBe(204);
  expect(await db.query("SELECT status FROM identity.accounts")).toEqual([{ status: "ACTIVE" }]);

  // No route yet, so directly.
  const login = (password: string) => identity.authentication.login({ email: EMAIL, password, deviceName: "laptop-of-quentin" }, { ipAddress: IP });
  expect(await login(STRANGER)).toMatchObject({ ok: false });
  const signedIn = await login(PASSWORD);
  if (!signedIn.ok || signedIn.value.kind !== "AUTHENTICATED") throw new Error("expected a login");
  known["refresh token"] = signedIn.value.session.refreshToken;
  known["access token"] = signedIn.value.session.accessToken;
  known["signing key"] = keys.accessToken[0]?.key.split("\n")[1] ?? "";
  known["device name"] = "laptop-of-quentin";
  known["device token"] = signedIn.value.session.deviceToken;
  expect(await db.query("SELECT 1 FROM identity.refresh_tokens, identity.familiar_devices")).toHaveLength(1);

  // A refresh, a request with a broken token, and a reuse with its notice.
  const refreshed = await identity.sessions.refresh({ refreshToken: known["refresh token"] }, { ipAddress: IP });
  if (!refreshed.ok) throw new Error("expected a refresh");
  known["second refresh token"] = refreshed.value.refreshToken;
  known["second access token"] = refreshed.value.accessToken;
  expect(await identity.sessions.authenticate(`${refreshed.value.accessToken}x`)).toMatchObject({ ok: false });
  expect(await identity.sessions.refresh({ refreshToken: known["refresh token"] }, { ipAddress: IP })).toMatchObject({ ok: false });
  expect(await searchDatabase(known)).toEqual({ ...ADDRESSES, "sessions.device_name": ["device name"] });
  expect(await worker.runOnce()).toContain("DELIVERED");
  expect(sender.sent.at(-1)?.content).toEqual({ type: "REFRESH_TOKEN_REUSE_NOTICE", to: EMAIL });
  // Writes the counts of refused requests.
  await db.closeReplicas();
  expect(await db.query("SELECT 1 FROM identity.rejection_counts")).not.toEqual([]);

  expect(await searchDatabase(known)).toEqual({ ...ADDRESSES, "sessions.device_name": ["device name"] });
  expect(events.length).toBeGreaterThan(1);
  expect(http.map(({ code }) => code)).toContain("INTERNAL_ERROR");
  expect(search(JSON.stringify([events, http]), known)).toEqual([]);
  for (const { headers, text } of answers) {
    expect(search(JSON.stringify(headers) + text, known)).toEqual([]);
    // No login by accident: nothing that a client could keep.
    expect(headers["set-cookie"]).toBeUndefined();
    expect(text).not.toMatch(/token|session|accountId/i);
  }
  for (const spy of output) expect(search(JSON.stringify(spy.mock.calls), known)).toEqual([]);
});
