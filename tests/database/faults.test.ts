// SEC-006 over HTTP: whatever fails, the answer is an error, nobody gets in, nothing is half done, and the same credentials work afterwards.
// Everything is real. A fault is put between Core and one port, or into PostgreSQL itself.
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { MemoryBffSessions } from "../../examples/nestjs-api/src/bff-sessions.js";
import { createIdentity, IdentityUnavailableError, type IdentityPorts } from "../../packages/identity-core/dist/index.js";
import { createNodeSecurity } from "../../packages/identity-node/src/index.js";
import { newKey, newSigningKey } from "../../packages/identity-node/test/support.js";
import type { TransportProfile } from "../../packages/identity-nestjs/src/index.js";
import { closeAll, cookiesOf, CURRENT, FROM_PAGE, LOGIN, LOGOUT, post, Product, REFRESH, send, SESSIONS, start, transportOf, type Answer } from "../../packages/identity-nestjs/test/support.js";
import { admin } from "../../packages/identity-prisma/test/server.js";
import { clear, clearLimits, createDatabase, type TestDatabase } from "../../packages/identity-prisma/test/support.js";

const EMAIL = "owner@example.test";
const PASSWORD = "violet harbour lantern";
const keys = { outbox: [newKey("o1")], rateLimit: [newKey("r1")], accessToken: [newSigningKey("a1")] };
const PROFILES = ["BROWSER_COOKIE", "NATIVE_TOKEN", "WEB_BFF"] as const;

let db: TestDatabase;
beforeAll(async () => { db = await createDatabase(); });
beforeEach(() => { Product.handled = 0; });
afterEach(async () => { vi.useRealTimers(); await closeAll(); await db.closeReplicas(); await clear(db); });
afterAll(async () => { await db.close(); });

/** `port.function`, and what happens there. */
type Fault = (work: () => unknown) => unknown;
const SYNCHRONOUS = ["pseudonyms", "tokens", "sealer"];
function withFaults(ports: IdentityPorts, planted: Map<string, Fault>): IdentityPorts {
  const wrap = (name: string, port: object) => new Proxy(port, { get(target, key) {
    const value: unknown = Reflect.get(target, key, target);
    if (typeof value !== "function") return value;
    return (...values: unknown[]) => {
      const work = (): unknown => Reflect.apply(value, target, values);
      const fault = planted.get(`${name}.${String(key)}`);
      if (!fault) return work();
      // The others reject, as the real ones do. Code that only expects one of the two would hide the fault.
      return SYNCHRONOUS.includes(name) ? fault(work) : Promise.resolve().then(() => fault(work));
    };
  } });
  return Object.fromEntries(Object.entries(ports).map(([name, port]: [string, unknown]) => [name, typeof port === "object" && port !== null && !Array.isArray(port) ? wrap(name, port) : port])) as unknown as IdentityPorts;
}
const unavailable = (reason: ConstructorParameters<typeof IdentityUnavailableError>[0]): Fault => () => { throw new IdentityUnavailableError(reason); };
const broken: Fault = () => { throw new TypeError(`unexpected, with ${PASSWORD}`); };

async function open(profile: TransportProfile, hashing = {}) {
  const persistence = db.replica();
  const planted = new Map<string, Fault>();
  const identity = await createIdentity({ verification: { confirmationPage: "https://app.example.test/verify" }, mfa: { mode: "DISABLED" }, accessTokens: { issuer: "https://identity.example.test", audience: "product" }, productWords: ["Kernovale"], trustedProxies: "none", hashing, limits: { minimumAnswerMs: 100 } }, (configuration) => {
    const security = createNodeSecurity(configuration, { keys });
    return withFaults({ ...security, unitOfWork: persistence.unitOfWork, rateLimits: persistence.rateLimits, sessionAccess: persistence.sessionAccess, refusals: persistence.refusals, observe: () => undefined, checks: [...security.checks, persistence.check] }, planted);
  });
  const { port, events } = await start(identity, { transport: profile === "WEB_BFF" ? transportOf(profile, new MemoryBffSessions(identity)) : transportOf(profile), host: { controllers: [Product] } });
  expect((await identity.authentication.register({ email: EMAIL, password: PASSWORD }, { ipAddress: "192.0.2.1" })).ok).toBe(true);
  await db.query("UPDATE identity.accounts SET status = 'ACTIVE', activated_at = now()");
  await db.query("UPDATE identity.account_email_claims SET verified_at = now(), expires_at = NULL");

  const page = profile === "NATIVE_TOKEN" ? {} : FROM_PAGE;
  const login = () => post(port, LOGIN, { email: EMAIL, password: PASSWORD }, page);
  /** Everything a signed-in client can do, always with the credentials of this login. */
  const client = (from: Answer) => {
    const { accessToken, refreshToken } = from.json["session"] as { accessToken?: string; refreshToken?: string };
    const headers = { ...page, cookie: cookiesOf(from).join("; "), ...(accessToken !== undefined && { authorization: `Bearer ${accessToken}` }) };
    // Without the access token, which alone could fail.
    const proof = { ...page, cookie: headers.cookie };
    const body = refreshToken === undefined ? {} : { refreshToken };
    return {
      read: () => send(port, "/product", { method: "GET", headers }), change: () => post(port, "/product", {}, headers),
      current: () => send(port, CURRENT, { method: "GET", headers }), list: () => send(port, SESSIONS, { method: "GET", headers }),
      refresh: () => post(port, REFRESH, body, proof), logout: () => post(port, LOGOUT, body, proof), logoutWithBoth: () => post(port, LOGOUT, body, headers),
    };
  };
  return { login, client, planted, events };
}
const state = async () => [await db.query("SELECT session_id, revoked_reason FROM identity.sessions ORDER BY 1"), await db.query("SELECT refresh_token_id, consumed_at FROM identity.refresh_tokens ORDER BY 1"), await db.query("SELECT device_id FROM identity.familiar_devices ORDER BY 1")];
/** A request that succeeds before the fault, so that an answer from some memory would show (SEC-006: no stale decision). */
async function warmUp({ read, current }: { read: () => Promise<Answer>; current: () => Promise<Answer> }) {
  expect([(await read()).status, (await current()).status]).toEqual([200, 200]);
  Product.handled = 0;
}
/** An error that gives nothing away: no credential, no cookie, not even a cleared one, and no cause. */
function expectError(answer: Answer, status: number) {
  expect([answer.status, answer.json["code"]]).toEqual([status, status === 503 ? "IDENTITY_UNAVAILABLE" : "INTERNAL_ERROR"]);
  expect(answer.headers["set-cookie"]).toBeUndefined();
  expect(answer.text).not.toMatch(/token|violet|unexpected|postgres|stack/i);
}

describe.each(PROFILES)("%s", (profile) => {
  const canRefresh = profile !== "WEB_BFF";

  /** The database as a whole. */
  const cut = () => admin(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '${db.name}'`);
  it.each([["is away", "ALLOW_CONNECTIONS false", "ALLOW_CONNECTIONS true"], ["only reads, like a replica", "SET default_transaction_read_only = on", "RESET default_transaction_read_only"]])("every route answers 503 while the database %s, and all goes on afterwards", async (_, fault, repair) => {
    const { login, client } = await open(profile);
    const signedIn = client(await login());
    await warmUp(signedIn);
    const before = await state();
    await admin(`ALTER DATABASE ${db.name} ${fault}`);
    try {
      await cut();
      const { read, change, current, list, refresh, logout } = signedIn;
      for (const attempt of [login, read, change, current, list, ...(canRefresh ? [refresh] : []), logout]) expectError(await attempt(), 503);
    } finally {
      await admin(`ALTER DATABASE ${db.name} ${repair}`);
      await cut();
    }
    expect(Product.handled).toBe(0);
    expect(await state()).toEqual(before);
    expect((await signedIn.change()).status).toBe(200);
    if (canRefresh) expect((await signedIn.refresh()).status).toBe(200);
    expect((await client(await login()).logout()).status).toBe(204);
  });

  type Action = "login" | "read" | "change" | "refresh" | "logout";
  const FAULTS: readonly (readonly [string, Parameters<typeof unavailable>[0], readonly Action[]])[] = [
    ["accessTokens.verify", "KEY_UNAVAILABLE", ["read", "change"]],
    ["accessTokens.issue", "KEY_UNAVAILABLE", ["login", "refresh"]],
    ["sessionAccess.find", "DATABASE_UNAVAILABLE", ["read", "change"]],
    ["unitOfWork.run", "DATABASE_UNAVAILABLE", ["login", "refresh", "logout"]],
    ["rateLimits.takeFixed", "DATABASE_UNAVAILABLE", ["login", "refresh"]],
    ["pseudonyms.digest", "KEY_UNAVAILABLE", ["login", "refresh"]],
    ["hasher.verify", "HASHING_BUSY", ["login"]],
    ["tokens.issue", "KEY_UNAVAILABLE", ["login", "refresh"]],
  ];
  it.each(FAULTS)("a fault in %s lets nobody in and changes nothing", async (name, reason, actions) => {
    const { login, client, planted, events } = await open(profile);
    const signedIn = { login, ...client(await login()) };
    await warmUp(signedIn);
    const before = await state();
    for (const action of actions) {
      if (action === "refresh" && !canRefresh) continue;
      for (const [fault, status] of [[unavailable(reason), 503], [broken, 500]] as const) {
        planted.set(name, fault);
        // Inside the session store of the Host, any error counts as its outage.
        expectError(await signedIn[action](), profile === "WEB_BFF" && action === "logout" ? 503 : status);
        planted.clear();
        expect(await state()).toEqual(before);
      }
    }
    expect(Product.handled).toBe(0);
    expect(events.length).toBeGreaterThan(1);
    expect(JSON.stringify(events)).not.toContain(PASSWORD);
    // The same credentials, so none of the failed attempts used them up.
    for (const action of ["read", ...(canRefresh ? ["refresh" as const] : []), "login"] as const) expect((await signedIn[action]()).status).toBe(200);
  });

  it("more logins than the queue for hashing holds: each one either succeeds completely or leaves nothing", async () => {
    const { login } = await open(profile, { concurrency: 1, queueLength: 1 });
    const answers = await Promise.all(Array.from({ length: 8 }, login));
    const succeeded = answers.filter(({ status }) => status === 200);
    for (const answer of answers) if (answer.status !== 200) expectError(answer, 503);
    expect(succeeded.length).toBeGreaterThan(0);
    expect(succeeded.length).toBeLessThan(8);
    expect(await db.query("SELECT 1 FROM identity.sessions")).toHaveLength(succeeded.length);
    expect(await db.query("SELECT 1 FROM identity.authentication_lockouts")).toEqual([]);
  });

  it("a login that was committed but got no answer gives no credentials", async () => {
    const { login, planted } = await open(profile);
    let runs = 0;
    // The first transaction only reads.
    planted.set("unitOfWork.run", async (work) => { const result = await work(); if (++runs === 2) throw new IdentityUnavailableError("OUTCOME_UNKNOWN"); return result; });
    expectError(await login(), 503);
    expect(await db.query("SELECT 1 FROM identity.sessions")).toHaveLength(1);
    expect((await login()).status).toBe(200);
  });
});

it("an account whose row stays locked: changes answer 503, and reading goes on", { timeout: 60_000 }, async () => {
  const { login, client } = await open("BROWSER_COOKIE");
  const signedIn = client(await login());
  const before = await state();
  const other = await db.session();
  await other.query("SELECT 1 FROM identity.accounts FOR UPDATE");
  const waiting = [login(), signedIn.logout(), signedIn.refresh()];
  expect((await signedIn.read()).status).toBe(200);
  for (const answer of await Promise.all(waiting)) expectError(answer, 503);
  await db.endSessions();
  expect(await state()).toEqual(before);
  expect((await signedIn.logout()).status).toBe(204);
});

it.each(["BROWSER_COOKIE", "NATIVE_TOKEN"] as const)("%s: a logout with both credentials, of which the access token cannot be checked, answers 503 and has ended the session", async (profile) => {
  const { login, client, planted } = await open(profile);
  const { logoutWithBoth, read } = client(await login());
  planted.set("accessTokens.verify", unavailable("KEY_UNAVAILABLE"));
  expectError(await logoutWithBoth(), 503);
  expect(await db.query("SELECT revoked_reason AS r FROM identity.sessions")).toEqual([{ r: "LOGOUT" }]);
  planted.clear();
  expect((await read()).status).toBe(401);
  expect((await logoutWithBoth()).status).toBe(204);
});

describe("refresh", () => {
  it.each(["BROWSER_COOKIE", "NATIVE_TOKEN"] as const)("%s: says whether the same token may be sent again, and is right", async (profile) => {
    const { login, client, planted } = await open(profile);
    const { refresh, read } = client(await login());
    planted.set("accessTokens.issue", unavailable("KEY_UNAVAILABLE"));
    expect((await refresh()).json).toMatchObject({ code: "IDENTITY_UNAVAILABLE", retrySafe: true });
    planted.clear();
    expect((await refresh()).status).toBe(200);
    await clearLimits(db);

    const second = client(await login());
    // The transaction that signed is the one of the refresh.
    const signed = { yes: false };
    planted.set("accessTokens.issue", (work) => { signed.yes = true; return work(); });
    planted.set("unitOfWork.run", async (work) => { const result = await work(); if (signed.yes) throw new IdentityUnavailableError("OUTCOME_UNKNOWN"); return result; });
    expect((await second.refresh()).json).toMatchObject({ code: "IDENTITY_UNAVAILABLE", retrySafe: false });
    planted.clear();
    expect((await second.refresh()).status).toBe(401);
    expect((await second.read()).status).toBe(401);
    expect((await read()).status).toBe(200);
  });
  it("WEB_BFF: when the refresh inside a request fails, the handler does not run", async () => {
    const { login, client, planted } = await open("WEB_BFF");
    const { read, change, current } = client(await login());
    await warmUp({ read, current });
    // Only the store of the Host reads this clock.
    vi.useFakeTimers({ toFake: ["Date"], now: Date.now() + 280_000 });
    planted.set("accessTokens.issue", unavailable("KEY_UNAVAILABLE"));
    for (const attempt of [read, change]) expectError(await attempt(), 503);
    expect(Product.handled).toBe(0);
    planted.clear();
    expect((await change()).status).toBe(200);
    expect(await db.query("SELECT 1 FROM identity.refresh_tokens")).toHaveLength(2);
  });
  it.each(["BROWSER_COOKIE", "NATIVE_TOKEN"] as const)("%s: a reuse whose notice cannot be stored gives no access and is found again", async (profile) => {
    const { login, client, planted } = await open(profile);
    const { refresh, logout, read } = client(await login());
    expect((await refresh()).status).toBe(200);
    planted.set("sealer.seal", unavailable("KEY_UNAVAILABLE"));
    for (const attempt of [refresh, logout]) expectError(await attempt(), 503);
    expect(await db.query("SELECT revoked_reason AS r FROM identity.sessions")).toEqual([{ r: null }]);
    planted.clear();
    expect((await refresh()).status).toBe(401);
    expect((await read()).status).toBe(401);
    expect(await db.query("SELECT revoked_reason AS r FROM identity.sessions")).toEqual([{ r: "REFRESH_REUSE" }]);
  });
});
