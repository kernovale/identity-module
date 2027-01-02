import { beforeEach, describe, expect, it } from "vitest";
import { IdentityUnavailableError, type IdentityConfigurationInput, type IdentityModule, type LoginCommand, type SessionCredentials } from "../src/index.js";
import { context, linkMode, OTHER, PASSWORD, World } from "./fakes.js";

const EMAIL = "Owner@example.test";
const FAILED = { ok: false, error: { code: "AUTHENTICATION_FAILED" } };
const DAY = 86_400;

let world: World;
let identity: IdentityModule;
const start = async (input: IdentityConfigurationInput = linkMode) => { world = new World(); identity = await world.start(input); };
const login = (password = PASSWORD, more: Partial<LoginCommand> = {}) => identity.authentication.login({ email: EMAIL, password, ...more }, context);
const signIn = async (more: Partial<LoginCommand> = {}): Promise<SessionCredentials> => {
  const result = await login(PASSWORD, more);
  if (!result.ok || result.value.kind !== "AUTHENTICATED") throw new Error("expected a login");
  return result.value.session;
};
/** Without the limit per IP, which has its own test. */
const guess = async (times: number, more: Partial<LoginCommand> = {}) => {
  for (let i = 0; i < times; i++) { expect(await login(OTHER, more)).toEqual(FAILED); world.advance(3); }
};
const activate = async () => {
  await identity.authentication.register({ email: EMAIL, password: PASSWORD }, context);
  await identity.emails.confirmVerification({ action: "CONFIRM_EXISTING_CREDENTIAL", proofToken: world.proofToken, password: PASSWORD }, context);
  world.state.events = [];
};
const change = (values: object) => { Object.assign(world.only(), values); };
const events = () => world.state.events.map(({ type, outcome }) => `${type} ${outcome}`);
const general = () => world.state.counters.get(`${world.only().accountId}:`);
beforeEach(async () => { await start(); await activate(); });

describe("AUTH-002 login", () => {
  it("creates one session and returns its secrets, of which only digests are stored", async () => {
    const session = await signIn({ deviceName: "Work laptop" });
    const [row, ...others] = world.state.sessions;
    expect(others).toEqual([]);
    expect(row).toMatchObject({ sessionId: session.sessionId, accountId: world.only().accountId, securityVersion: 1, deviceName: "Work laptop", idleTimeoutSeconds: 1800 });
    expect((row?.idleExpiresAt.getTime() ?? 0) - world.now.getTime()).toBe(1_800_000);
    expect(row?.absoluteExpiresAt).toEqual(session.absoluteExpiresAt);
    expect(session.absoluteExpiresAt.getTime() - world.now.getTime()).toBe(DAY * 1000);
    const stored = JSON.stringify([world.state.sessions, world.state.devices, world.state.events]);
    for (const secret of [session.refreshToken, session.deviceToken, PASSWORD, EMAIL]) expect(stored).not.toContain(secret);
    expect(events()).toEqual(["AUTHENTICATION_ATTEMPT SUCCESS", "SESSION_CREATED SUCCESS"]);
    expect(world.state.events.every((event) => event.sessionId === session.sessionId)).toBe(true);
  });

  it("finds the address in any case", async () => {
    expect(await identity.authentication.login({ email: EMAIL.toLowerCase(), password: PASSWORD }, context)).toMatchObject({ ok: true });
  });

  it.each<[string, () => void | Promise<void>, string]>([
    ["an unknown address", () => { world.state.claims.clear(); }, PASSWORD],
    ["a wrong password", () => undefined, OTHER],
    ["a suspended account", () => { change({ status: "SUSPENDED" }); }, PASSWORD],
    ["a suspended account and a wrong password", () => { change({ status: "SUSPENDED" }); }, OTHER],
    ["an unverified account", async () => { await start(); await identity.authentication.register({ email: EMAIL, password: PASSWORD }, context); world.state.events = []; }, PASSWORD],
    ["an administrator", () => { world.state.administrators.add(world.only().accountId); }, PASSWORD],
    ["a locked account", async () => { await guess(5); }, PASSWORD],
    ["an account without a password", () => { world.state.credentials.clear(); }, PASSWORD],
  ])("refuses %s in the same way, after exactly one hash, without a session or device", async (_name, prepare, password) => {
    await prepare();
    world.verified.length = 0;
    const hashed = world.hashed.length;
    expect(await login(password)).toEqual(FAILED);
    expect([world.verified.length, world.hashed.length - hashed]).toEqual([1, 0]);
    expect([world.state.sessions, world.state.devices]).toEqual([[], []]);
  });

  it("compares with the dummy hash when there is no account", async () => {
    world.verified.length = 0;
    await identity.authentication.login({ email: "nobody@example.test", password: PASSWORD }, context);
    expect(world.verified).toEqual(["dummy"]);
  });

  it("answers register and then login in the same way for a free and a taken address (C1)", async () => {
    const probe = async (email: string) => [await identity.authentication.register({ email, password: OTHER }, context), await identity.authentication.login({ email, password: OTHER }, context)];
    expect(await probe("free@example.test")).toEqual(await probe(EMAIL));
  });

  it.each([
    ["email", { email: "nobody" }, "email"], ["empty password", { password: "" }, "password"], ["long password", { password: "x".repeat(2049) }, "password"],
    ["empty device name", { deviceName: "" }, "deviceName"], ["device name of 65 characters", { deviceName: "x".repeat(65) }, "deviceName"],
    ["device name with a line break", { deviceName: "a\nb" }, "deviceName"], ["device name with a zero byte", { deviceName: "a\0" }, "deviceName"], ["device name that is no text", { deviceName: "\ud800" }, "deviceName"],
  ])("refuses a bad %s before any limit, read or hash", async (_name, more, field) => {
    const before = [world.limitCalls.length, world.transactions, world.verified.length];
    expect(await identity.authentication.login({ email: EMAIL, password: PASSWORD, ...more }, context)).toEqual({ ok: false, error: { code: "VALIDATION_FAILED", issues: [{ field, reason: "MALFORMED" }] } });
    expect([world.limitCalls.length, world.transactions, world.verified.length]).toEqual(before);
  });
  it("counts characters of a device name, not UTF-16 units", async () => { await signIn({ deviceName: "😀".repeat(64) }); });

  it("limits each client to 30 a minute before any read or hash", async () => {
    for (let i = 0; i < 30; i++) await identity.authentication.login({ email: `user${String(i)}@example.test`, password: PASSWORD }, context);
    const before = [world.transactions, world.verified.length];
    expect(await login()).toEqual({ ok: false, error: { code: "RATE_LIMIT_EXCEEDED", retryAfterSeconds: 30 } });
    expect([world.transactions, world.verified.length]).toEqual(before);
  });
});

describe("what changed while the password was checked", () => {
  it.each<[string, () => void]>([
    ["the password", () => { world.state.revisions.set(world.only().accountId, 2); }],
    ["the security version", () => { change({ securityVersion: 2 }); }],
    ["the status", () => { change({ status: "SUSPENDED" }); }],
    ["the credential, which is gone", () => { world.state.credentials.clear(); }],
  ])("%s: nobody signs in and nothing is counted", async (_name, interfere) => {
    for (const password of [PASSWORD, OTHER]) {
      world.hashing = interfere;
      expect(await login(password)).toEqual(FAILED);
      expect([world.state.sessions.length, world.state.counters.size, world.state.events.length]).toEqual([0, 0, 0]);
      await start(); await activate();
    }
  });
});

describe("failures", () => {
  it("locks after five, and a right password then changes nothing", async () => {
    await guess(5);
    const locked = general();
    expect(locked).toMatchObject({ level: 1, recentFailures: [] });
    expect(events()).toEqual([...Array<string>(5).fill("AUTHENTICATION_ATTEMPT FAILURE"), "AUTHENTICATION_LOCKED SUCCESS"]);
    expect(await login()).toEqual(FAILED);
    await guess(3);
    expect(general()).toEqual(locked);
    expect(events()).toHaveLength(6);
    world.advance(60);
    await signIn();
    expect(general()).toEqual({ level: 0, recentFailures: [], lockedUntil: null });
  });

  it("does not count for an account that is not active", async () => {
    change({ status: "SUSPENDED" });
    await guess(6);
    expect([world.state.counters.size, events()]).toEqual([0, []]);
  });

  it("counts nothing when the hash queue is full or the database is away", async () => {
    world.hashing = () => { throw new IdentityUnavailableError("HASHING_BUSY"); };
    await expect(login(OTHER)).rejects.toThrow("HASHING_BUSY");
    world.hashing = () => undefined;
    world.interrupt({ 2: () => { throw new IdentityUnavailableError("DATABASE_UNAVAILABLE"); } });
    await expect(login(OTHER)).rejects.toThrow("DATABASE_UNAVAILABLE");
    expect(world.state.counters.size).toBe(0);
  });

  it("an administrator with the right password gets no session, clears nothing, and is reported", async () => {
    await guess(3);
    world.state.administrators.add(world.only().accountId);
    expect(await login()).toEqual(FAILED);
    expect(general()?.recentFailures).toHaveLength(3);
    expect([world.state.sessions, world.state.devices, world.observed]).toEqual([[], [], [{ code: "MFA_UNAVAILABLE" }]]);
  });

  it("an administrator whose account is locked is refused like everybody and not reported", async () => {
    world.state.administrators.add(world.only().accountId);
    await guess(5);
    expect(await login()).toEqual(FAILED);
    expect(world.observed).toEqual([]);
  });
});

describe("familiar devices", () => {
  it("is not locked by failures elsewhere, and locks nobody else", async () => {
    const { deviceToken } = await signIn();
    await guess(5);
    expect(await login()).toEqual(FAILED);
    await signIn({ deviceToken });
    await guess(5, { deviceToken });
    expect(await login(PASSWORD, { deviceToken })).toEqual(FAILED);
    world.advance(60);
    const other = await signIn();
    await guess(5, { deviceToken });
    await signIn({ deviceToken: other.deviceToken });
  });

  it("clears only its own counter", async () => {
    const { deviceToken } = await signIn();
    await guess(3);
    await signIn({ deviceToken });
    expect(general()?.recentFailures).toHaveLength(3);
  });

  it.each<[string, (token: string) => string | Promise<string>]>([
    ["unknown", () => "A".repeat(43)], ["malformed", () => "no token"],
    ["expired", (token) => { world.advance(90 * DAY); return token; }],
    ["from before a security change", (token) => { change({ securityVersion: 2 }); return token; }],
    ["of another account", () => {
      world.state.devices = world.state.devices.map((device) => ({ ...device, accountId: "somebody else" }));
      return "";
    }],
  ])("a secret that is %s counts as none", async (_name, prepare) => {
    const session = await signIn();
    const deviceToken = (await prepare(session.deviceToken)) || session.deviceToken;
    await guess(1, { deviceToken });
    expect(general()?.recentFailures).toHaveLength(1);
    expect((await signIn({ deviceToken })).deviceToken).not.toBe(deviceToken);
  });

  it("works until the last moment of 90 days, and each login starts them again", async () => {
    const { deviceToken } = await signIn();
    for (let i = 0; i < 1; i++) { world.advance(90 * DAY - 1); expect((await signIn({ deviceToken })).deviceToken).toBe(deviceToken); }
    expect(world.state.devices).toHaveLength(1);
  });

  it("replaces a secret after 180 days and keeps the device with its counter", async () => {
    const first = await signIn();
    for (let i = 0; i < 2; i++) { world.advance(89 * DAY); expect((await signIn({ deviceToken: first.deviceToken })).deviceToken).toBe(first.deviceToken); }
    const id = world.state.devices[0]?.deviceId;
    world.advance(2 * DAY);
    const renewed = await signIn({ deviceToken: first.deviceToken });
    expect(renewed.deviceToken).not.toBe(first.deviceToken);
    expect(world.state.devices.map((device) => device.deviceId)).toEqual([id]);
    await guess(1, { deviceToken: first.deviceToken });
    expect(general()?.recentFailures).toHaveLength(1);
  });

  it("keeps the 20 used last, so a device in daily use stays (B1)", async () => {
    const daily = await signIn();
    for (let i = 0; i < 25; i++) {
      world.advance(60);
      await signIn();
      world.advance(60);
      expect((await signIn({ deviceToken: daily.deviceToken })).deviceToken).toBe(daily.deviceToken);
    }
    expect(world.state.devices).toHaveLength(20);
  });
});

describe("outdated hash (PWD-001)", () => {
  const stored = () => world.state.credentials.get(world.only().accountId) ?? "";
  const expire = () => { world.outdated.add(stored()); world.hashed.length = 0; return stored(); };

  it("is replaced after the login, with the same revision", async () => {
    const old = expire();
    await signIn();
    expect([stored() === old, world.hashed, world.state.revisions.get(world.only().accountId)]).toEqual([false, [PASSWORD], undefined]);
  });
  it("is not touched when the login is refused, also with the right password on a locked account", async () => {
    await guess(5);
    const old = expire();
    expect(await login()).toEqual(FAILED);
    expect([stored(), world.hashed]).toEqual([old, []]);
  });
  it("does not undo a password that changed meanwhile", async () => {
    expire();
    world.before = {};
    // Transactions from here: read, decide, replace.
    world.interrupt({ 3: () => { world.state.credentials.set(world.only().accountId, "changed"); } });
    await signIn();
    expect(stored()).toBe("changed");
  });
  it.each<[string, () => void]>([
    ["the queue is full", () => { let calls = 0; world.hashing = () => { if (++calls === 2) throw new IdentityUnavailableError("HASHING_BUSY"); }; }],
    ["the database is away", () => { world.interrupt({ 3: () => { throw new IdentityUnavailableError("OUTCOME_UNKNOWN"); } }); }],
  ])("does not fail the login when %s", async (_name, prepare) => {
    const old = expire();
    prepare();
    await signIn();
    expect([stored(), world.observed]).toEqual([old, [{ code: "PASSWORD_REHASH_FAILED" }]]);
  });
});

describe("M3 decision A8: fixed time", () => {
  /** Every pause, with what had happened when it began and when the work went on after it. */
  const record = () => {
    const pauses: { ms: number; verified: number; transactions: number; end: () => void }[] = [];
    world.transactions = 0;
    world.verified.length = 0;
    world.hashed.length = 0;
    world.delay = (ms) => new Promise((end) => { pauses.push({ ms, verified: world.verified.length, transactions: world.transactions, end }); });
    return pauses;
  };
  const settle = () => new Promise((done) => { setImmediate(done); });

  it.each<[string, string, string, (() => void)?]>([
    ["right password", EMAIL, PASSWORD], ["wrong password", EMAIL, OTHER], ["unknown address", "nobody@example.test", PASSWORD],
    ["suspended account", EMAIL, PASSWORD, () => { change({ status: "SUSPENDED" }); }],
  ])("login, %s: the hash waits for the first pause, the answer for the second and for the whole", async (_name, email, password, prepare) => {
    await start({ ...linkMode, limits: { minimumDatabaseMs: 250, minimumAnswerMs: 700 } });
    await activate();
    prepare?.();
    const pauses = record();
    let answered = false;
    const answer = identity.authentication.login({ email, password }, context).then(() => { answered = true; });
    await settle();
    expect(pauses.map((p) => p.ms)).toEqual([700, 250]);
    expect([world.transactions, world.verified.length]).toEqual([1, 0]);
    pauses[1]?.end();
    await settle();
    expect(pauses.map(({ ms, verified, transactions }) => [ms, verified, transactions])).toEqual([[700, 0, 0], [250, 0, 0], [250, 1, 1]]);
    pauses[2]?.end();
    await settle();
    expect(answered).toBe(false);
    pauses[0]?.end();
    await answer;
  });

  it("login: a failing database takes as long", async () => {
    const pauses = record();
    world.interrupt({ 1: () => { throw new IdentityUnavailableError("DATABASE_UNAVAILABLE"); } });
    let ended = false;
    const answer = login().catch(() => { ended = true; });
    await settle();
    pauses[1]?.end();
    await settle();
    expect(ended).toBe(false);
    pauses[0]?.end();
    await answer;
    expect(ended).toBe(true);
  });

  it.each([["new", "new@example.test"], ["taken", EMAIL]])("registration of a %s address: the pause starts after the hash and covers limit and transaction", async (_name, email) => {
    await start({ ...linkMode, limits: { minimumDatabaseMs: 250, minimumAnswerMs: 700 } });
    await activate();
    const pauses = record();
    const limits = world.limitCalls.length;
    let answered = false;
    world.hashing = () => { expect(pauses).toHaveLength(1); };
    const answer = identity.authentication.register({ email, password: PASSWORD }, context).then(() => { answered = true; });
    await settle();
    expect(pauses.map(({ ms, transactions }) => [ms, transactions])).toEqual([[700, 0], [250, 0]]);
    expect([world.hashed.length, world.transactions, world.limitCalls.length - limits]).toEqual([1, 1, 2]);
    pauses[0]?.end();
    await settle();
    expect(answered).toBe(false);
    pauses[1]?.end();
    await answer;
  });
});
