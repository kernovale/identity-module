import { beforeEach, describe, expect, it } from "vitest";
import { endEverySession, SessionService } from "../src/application/sessions.js";
import { checkConfiguration } from "../src/configuration/configuration.js";
import { idleDeadlineAfterActivity, isLive, type SessionState } from "../src/domain/session/session.js";
import { IdentityUnavailableError, type IdentityModule, type SessionCredentials, type VerifiedPrincipal } from "../src/index.js";
import { context, linkMode, PASSWORD, World } from "./fakes.js";

const EMAIL = "Owner@example.test";
const DONE = { ok: true, value: undefined };
const INVALID = { ok: false, error: { code: "SESSION_INVALID" } };
const EXPIRED = { ok: false, error: { code: "ACCESS_TOKEN_EXPIRED" } };
const NOW = new Date("2027-01-01T12:00:00Z");
const at = (ms: number) => new Date(NOW.getTime() + ms);

let world: World;
let identity: IdentityModule;
/** With the functions that are not public before M4. */
let internal: SessionService;
beforeEach(async () => {
  world = new World();
  identity = await world.start(linkMode);
  internal = new SessionService(world.ports, checkConfiguration(linkMode));
  await identity.authentication.register({ email: EMAIL, password: PASSWORD }, context);
  await identity.emails.confirmVerification({ action: "CONFIRM_EXISTING_CREDENTIAL", proofToken: world.proofToken, password: PASSWORD }, context);
  world.state.events = [];
  world.refusals.length = 0;
});
const signIn = async (): Promise<SessionCredentials> => {
  const result = await identity.authentication.login({ email: EMAIL, password: PASSWORD }, context);
  if (!result.ok || result.value.kind !== "AUTHENTICATED") throw new Error("expected a login");
  world.state.events = [];
  return result.value.session;
};
const principalOf = async ({ accessToken }: { accessToken: string }): Promise<VerifiedPrincipal> => {
  const result = await identity.sessions.authenticate(accessToken);
  if (!result.ok) throw new Error(result.error.code);
  return result.value;
};
const refresh = (refreshToken: string) => identity.sessions.refresh({ refreshToken }, context);
const rotated = async (refreshToken: string) => { const result = await refresh(refreshToken); if (!result.ok) throw new Error(result.error.code); return result.value; };
const row = (index = 0) => { const found = world.state.sessions[index]; if (!found) throw new Error("no session"); return found; };
const events = () => world.state.events.map(({ type, outcome, reason }) => [type, outcome, reason].filter(Boolean).join(" "));
const REUSE = ["SESSION_REVOKED SUCCESS REFRESH_REUSE", "REFRESH_TOKEN_REUSE_DETECTED FAILURE"];
const noKey = () => { throw new IdentityUnavailableError("KEY_UNAVAILABLE"); };

describe("the session rules", () => {
  const account = { accountId: "a", status: "ACTIVE", securityVersion: 3 } as const;
  const session: SessionState = { sessionId: "s", accountId: "a", securityVersion: 3, deviceName: null, createdAt: at(-3_600_000), lastActivityAt: at(-60_000), idleTimeoutSeconds: 1800, idleExpiresAt: at(1), absoluteExpiresAt: at(1), revokedAt: null };
  it("keep a session until one millisecond before its deadlines", () => { expect(isLive(session, account, NOW)).toBe(true); });
  it.each<[string, Partial<SessionState>, object]>([
    ["at the idle deadline", { idleExpiresAt: NOW }, {}], ["at the absolute deadline", { absoluteExpiresAt: NOW }, {}], ["when revoked", { revokedAt: NOW }, {}], ["when revoked in the future", { revokedAt: at(1000) }, {}],
    ["of another version", {}, { securityVersion: 4 }], ["of an older version", {}, { securityVersion: 2 }], ["of a suspended account", {}, { status: "SUSPENDED" }], ["of a deleted account", {}, { status: "DELETED" }], ["of a pending account", {}, { status: "PENDING_VERIFICATION" }], ["of another account", {}, { accountId: "b" }],
  ])("end a session %s", (_name, change, other) => { expect(isLive({ ...session, ...change }, { ...account, ...other }, NOW)).toBe(false); });
  it("end a session without an account", () => { expect(isLive(session, undefined, NOW)).toBe(false); });
  it.each<[string, Partial<SessionState>, Date | undefined]>([
    ["nothing in the first minute", { lastActivityAt: at(-59_999) }, undefined], ["the idle timeout after a minute", { absoluteExpiresAt: at(9_000_000) }, at(1_800_000)],
    ["no more than the absolute deadline", { absoluteExpiresAt: at(1000) }, at(1000)], ["nothing when the clock stepped back", { lastActivityAt: at(5000) }, undefined],
    ["never less than before", { absoluteExpiresAt: at(9_000_000), idleExpiresAt: at(2_000_000) }, at(2_000_000)],
  ])("extend by %s", (_name, change, expected) => { expect(idleDeadlineAfterActivity({ ...session, ...change }, NOW)).toEqual(expected); });
});

describe("SES-001 every protected request", () => {
  it("accepts a fresh login", async () => {
    const session = await signIn();
    expect(session.accessTokenExpiresInSeconds).toBe(300);
    expect(await identity.sessions.authenticate(session.accessToken)).toEqual({ ok: true, value: { accountId: world.only().accountId, sessionId: session.sessionId } });
  });
  it.each<[string, () => void]>([
    ["a revoked session", () => { row().revokedAt = world.now; }], ["a suspended account", () => { Object.assign(world.only(), { status: "SUSPENDED" }); }], ["a new security version", () => { Object.assign(world.only(), { securityVersion: 2 }); }],
    ["the idle deadline", () => { Object.assign(row(), { idleExpiresAt: world.now }); }], ["a session that is gone", () => { world.state.sessions = []; }], ["a session of another account than the token says", () => { world.claims = (claims) => ({ ...claims, accountId: "somebody" }); }],
    ["a key whose time is over", () => { world.claims = (claims) => ({ ...claims, keyUsableUntil: world.now }); }], ["a token from more than 5 seconds ahead", () => { world.claims = (claims) => ({ ...claims, issuedAt: new Date(world.now.getTime() + 5001) }); }],
  ])("refuses %s although the token is valid", async (_name, change) => {
    const { accessToken } = await signIn();
    change();
    expect(await identity.sessions.authenticate(accessToken)).toEqual(INVALID);
    expect(world.refusals).toEqual(["AUTHENTICATION_ATTEMPT ACCESS_TOKEN"]);
  });
  it("tolerates 5 seconds between the clocks, for the token only", async () => {
    const { accessToken } = await signIn();
    const from = world.now.getTime();
    const tokenEnd = Math.floor(from / 1000) * 1000 + 300_000;
    world.claims = (claims) => ({ ...claims, issuedAt: new Date(from + 5000), keyUsableUntil: new Date(from + 1) });
    expect(await identity.sessions.authenticate(accessToken)).toMatchObject({ ok: true });
    world.claims = (claims) => claims;
    world.now = new Date(tokenEnd + 4999);
    expect(await identity.sessions.authenticate(accessToken)).toMatchObject({ ok: true });
    world.now = new Date(tokenEnd + 5000);
    expect(await identity.sessions.authenticate(accessToken)).toEqual(EXPIRED);
  });
  it("says expired only when a refresh could help, and does not count that as refused", async () => {
    const { accessToken } = await signIn();
    world.advance(400);
    expect(await identity.sessions.authenticate(accessToken)).toEqual(EXPIRED);
    expect(world.refusals).toEqual([]);
    row().revokedAt = world.now;
    expect(await identity.sessions.authenticate(accessToken)).toEqual(INVALID);
  });
  it("refuses a token that is not ours before it reads the database", async () => {
    world.databaseIsAway = true;
    expect(await identity.sessions.authenticate("x")).toEqual(INVALID);
  });
  it("throws when the database or a key is away, and never calls that an invalid session", async () => {
    const { accessToken } = await signIn();
    world.databaseIsAway = true;
    await expect(identity.sessions.authenticate(accessToken)).rejects.toMatchObject({ reason: "DATABASE_UNAVAILABLE" });
    world.databaseIsAway = false;
    world.signing = noKey;
    await expect(identity.sessions.authenticate(accessToken)).rejects.toMatchObject({ reason: "KEY_UNAVAILABLE" });
    expect(world.refusals).toEqual([]);
  });
});

describe("login and its access token", () => {
  it("keeps nothing when it cannot be signed", async () => {
    world.signing = noKey;
    await expect(signIn()).rejects.toMatchObject({ reason: "KEY_UNAVAILABLE" });
    expect([world.state.sessions, world.state.refreshTokens, world.state.devices, world.state.events]).toEqual([[], [], [], []]);
  });
  it("counts refused logins that have no event of their own", async () => {
    await identity.authentication.login({ email: "nobody@example.test", password: PASSWORD }, context);
    expect([world.refusals, events()]).toEqual([["AUTHENTICATION_ATTEMPT LOGIN"], []]);
    await identity.authentication.login({ email: EMAIL, password: "wrong password here" }, context);
    expect(world.refusals).toEqual(["AUTHENTICATION_ATTEMPT LOGIN"]);
    expect(events()).toEqual(["AUTHENTICATION_ATTEMPT FAILURE WRONG_PASSWORD"]);
  });
});

describe("SES-003 refresh", () => {
  it("returns new secrets and extends no deadline", async () => {
    const session = await signIn();
    const before = { ...row() };
    world.advance(100);
    const next = await rotated(session.refreshToken);
    expect(next).toMatchObject({ sessionId: session.sessionId, absoluteExpiresAt: session.absoluteExpiresAt, accessTokenExpiresInSeconds: 300 });
    expect(new Set([session.refreshToken, next.refreshToken, session.accessToken, next.accessToken]).size).toBe(4);
    expect(row()).toEqual(before);
    expect(world.state.refreshTokens.map(({ consumedAt, previous }) => [consumedAt !== null, previous !== null])).toEqual([[true, false], [false, true]]);
    expect(await identity.sessions.authenticate(next.accessToken)).toMatchObject({ ok: true });
    expect(events()).toEqual([]);
  });
  it("issues no access token beyond the absolute deadline, and none in its last second", async () => {
    const { refreshToken } = await signIn();
    const end = new Date(Math.ceil(world.now.getTime() / 1000) * 1000 + 40_000);
    Object.assign(row(), { idleExpiresAt: new Date(end.getTime() + 999), absoluteExpiresAt: new Date(end.getTime() + 999) });
    world.now = new Date(end.getTime() - 30_000);
    const next = await rotated(refreshToken);
    expect(next.accessTokenExpiresInSeconds).toBe(30);
    world.now = end;
    expect(await refresh(next.refreshToken)).toEqual(INVALID);
    expect(world.state.refreshTokens.filter(({ consumedAt }) => !consumedAt)).toHaveLength(1);
  });
  it("ends the session when a used token comes back, tells the owner, and answers as for any other token", async () => {
    const session = await signIn();
    const next = await rotated(session.refreshToken);
    expect(await refresh(session.refreshToken)).toEqual(INVALID);
    expect(row()).toMatchObject({ revokedAt: world.now, reason: "REFRESH_REUSE" });
    expect(events()).toEqual(REUSE);
    // It has its own event, so it is not counted as well.
    expect(world.refusals).toEqual([]);
    expect(world.state.messages.at(-1)?.sealed.expiresAt).toEqual(new Date(world.now.getTime() + 86_400_000));
    expect(world.state.events.every((event) => event.sessionId === session.sessionId && event.accountId === row().accountId && event.traceId === context.traceId)).toBe(true);
    expect(world.state.messages.at(-1)?.content).toEqual({ type: "REFRESH_TOKEN_REUSE_NOTICE", to: EMAIL });
    // Nothing of the family works, and nothing is written twice.
    for (const token of [next.refreshToken, session.refreshToken]) expect(await refresh(token)).toEqual(INVALID);
    expect(await identity.sessions.authenticate(next.accessToken)).toEqual(INVALID);
    expect(events()).toEqual(REUSE);
  });
  it.each(["", "short", "x".repeat(43), "x".repeat(5000)])("refuses an unknown token", async (token) => {
    await signIn();
    expect(await refresh(token)).toEqual(INVALID);
    expect(world.refusals).toEqual(["AUTHENTICATION_ATTEMPT REFRESH"]);
    expect(row().revokedAt).toBeNull();
  });
  it.each<[string, () => void]>([
    ["a suspended account", () => { Object.assign(world.only(), { status: "SUSPENDED" }); }], ["a new security version", () => { Object.assign(world.only(), { securityVersion: 2 }); }],
    ["the idle deadline", () => { Object.assign(row(), { idleExpiresAt: world.now }); }], ["a revoked session", () => { row().revokedAt = world.now; }],
  ])("refuses after %s and writes nothing", async (_name, change) => {
    const session = await signIn();
    const next = await rotated(session.refreshToken);
    change();
    for (const token of [next.refreshToken, session.refreshToken]) expect(await refresh(token)).toEqual(INVALID);
    expect([world.state.refreshTokens.length, events().length]).toEqual([2, 0]);
  });
  it("keeps the old token when the new access token cannot be signed", async () => {
    const { refreshToken } = await signIn();
    world.signing = noKey;
    await expect(refresh(refreshToken)).rejects.toMatchObject({ reason: "KEY_UNAVAILABLE" });
    world.signing = () => undefined;
    expect(await refresh(refreshToken)).toMatchObject({ ok: true });
    expect(events()).toEqual([]);
  });
  it("never writes a time before the one it follows when the clock steps back", async () => {
    const { refreshToken } = await signIn();
    const issued = world.now;
    world.now = new Date(issued.getTime() - 3000);
    await rotated(refreshToken);
    expect(world.state.refreshTokens.map(({ issuedAt, consumedAt }) => [issuedAt, consumedAt])).toEqual([[issued, issued], [issued, null]]);
  });
});

describe("limits of refresh", () => {
  const limited = (retryAfterSeconds = expect.any(Number) as number) => ({ ok: false, error: { code: "RATE_LIMIT_EXCEEDED", retryAfterSeconds } });
  it("allows 10 a minute for a session and keeps the token when it refuses", async () => {
    let { refreshToken } = await signIn();
    for (let i = 0; i < 10; i++) ({ refreshToken } = await rotated(refreshToken));
    expect(await refresh(refreshToken)).toEqual(limited());
    expect(world.refusals).toEqual(["RATE_LIMIT_EXCEEDED REFRESH_SESSION"]);
    world.advance(61);
    await rotated(refreshToken);
  });
  it("limits a client also with a token that is current", async () => {
    const { refreshToken } = await signIn();
    for (let i = 0; i < 300; i++) await refresh("x".repeat(43));
    expect(await refresh(refreshToken)).toEqual(limited());
    expect(world.refusals.at(-1)).toBe("RATE_LIMIT_EXCEEDED REFRESH_IP");
    world.advance(61);
    await rotated(refreshToken);
  });
  it("uses the limits of the Host, and one count for each session", async () => {
    const strict = new SessionService(world.ports, checkConfiguration({ ...linkMode, limits: { refreshesPerSessionPerMinute: 1, refreshesPerIpPerMinute: 30 }, accessTokens: { ...linkMode.accessTokens, lifetimeSeconds: 60 } }));
    const [a, b] = [await signIn(), await signIn()];
    const first = await strict.refresh(a, context);
    if (!first.ok) throw new Error(first.error.code);
    expect(first.value.accessTokenExpiresInSeconds).toBe(60);
    expect(await strict.refresh(first.value, context)).toEqual(limited());
    expect(await strict.refresh(b, context)).toMatchObject({ ok: true });
    for (let i = 0; i < 27; i++) expect(await strict.refresh({ refreshToken: "x" }, context)).toEqual(INVALID);
    expect(await strict.refresh({ refreshToken: "x" }, context)).toEqual(limited());
  });
  it("counts failed reuses of each session alone", async () => {
    const [a, b] = [await signIn(), await signIn()];
    for (const { refreshToken } of [a, b]) await rotated(refreshToken);
    world.sealing = noKey;
    for (let i = 0; i < 10; i++) await expect(refresh(a.refreshToken)).rejects.toMatchObject({ reason: "KEY_UNAVAILABLE" });
    world.sealing = () => undefined;
    expect([await refresh(a.refreshToken), await refresh(b.refreshToken)]).toEqual([limited(), INVALID]);
    expect(events()).toEqual(REUSE);
  });
  it("never takes an ordinary outage for a reuse", async () => {
    const { refreshToken } = await signIn();
    world.signing = noKey;
    for (let i = 0; i < 10; i++) await expect(refresh(refreshToken)).rejects.toMatchObject({ reason: "KEY_UNAVAILABLE" });
    expect(world.observed).toEqual([]);
    world.signing = () => undefined;
    world.advance(61);
    await rotated(refreshToken);
    // Nor has it used up the attempts of a real one.
    expect(await refresh(refreshToken)).toEqual(INVALID);
    expect(events()).toEqual(REUSE);
  });
  it("finds a reuse also when both limits are used up (C5)", async () => {
    const session = await signIn();
    let { refreshToken } = await rotated(session.refreshToken);
    for (let i = 0; i < 9; i++) ({ refreshToken } = await rotated(refreshToken));
    for (let i = 0; i < 300; i++) await refresh("x".repeat(43));
    expect(await refresh("x".repeat(43))).toEqual(limited());
    expect(await refresh(refreshToken)).toEqual(limited());
    expect(await refresh(session.refreshToken)).toEqual(INVALID);
    expect(events()).toEqual(REUSE);
  });
  it("counts an unknown or ended token for the client and never for a session", async () => {
    const { refreshToken } = await signIn();
    row().revokedAt = world.now;
    world.limitCalls.length = 0;
    await refresh(refreshToken);
    await refresh("x".repeat(43));
    expect(world.limitCalls.map(({ scope }) => scope)).toEqual(["REFRESH_IP", "REFRESH_IP"]);
  });
  it("counts only a reuse that could not be announced, and then stops it after 10", async () => {
    const session = await signIn();
    await rotated(session.refreshToken);
    world.sealing = noKey;
    for (let i = 0; i < 10; i++) await expect(refresh(session.refreshToken)).rejects.toMatchObject({ reason: "KEY_UNAVAILABLE" });
    expect(world.observed.map(({ code }) => code)).toEqual(Array.from({ length: 10 }, () => "REUSE_NOT_RECORDED"));
    expect([row().revokedAt, events()]).toEqual([null, []]);
    const before = world.transactions;
    expect(await refresh(session.refreshToken)).toEqual(limited());
    await expect(identity.sessions.logout({ refreshToken: session.refreshToken }, context)).rejects.toMatchObject({ reason: "KEY_UNAVAILABLE" });
    // Only the two reads without a lock.
    expect(world.transactions - before).toBe(2);
    world.sealing = () => undefined;
    world.advance(61);
    expect(await refresh(session.refreshToken)).toEqual(INVALID);
    expect(events()).toEqual(REUSE);
  });
});

describe("SES-004 logout", () => {
  const logout = (command: { accessToken?: string; refreshToken?: string }) => identity.sessions.logout(command, context);
  const LOGGED_OUT = ["SESSION_REVOKED SUCCESS LOGOUT"];
  it("ends the session by either token, also when the access token has expired", async () => {
    for (const use of [(s: SessionCredentials) => ({ accessToken: s.accessToken }), (s: SessionCredentials) => ({ refreshToken: s.refreshToken }), (s: SessionCredentials) => ({ accessToken: s.accessToken, refreshToken: s.refreshToken })]) {
      const session = await signIn();
      expect(await logout(use(session))).toEqual(DONE);
      expect(events()).toEqual(LOGGED_OUT);
      expect([await refresh(session.refreshToken), await identity.sessions.authenticate(session.accessToken)]).toEqual([INVALID, INVALID]);
      expect(await logout(use(session))).toEqual(DONE);
      expect(events()).toEqual(LOGGED_OUT);
    }
    const session = await signIn();
    world.advance(400);
    expect(await logout({ accessToken: session.accessToken, refreshToken: session.refreshToken })).toEqual(DONE);
    expect(events()).toEqual(LOGGED_OUT);
  });
  it("ends both sessions when the tokens belong to two", async () => {
    const [a, b] = [await signIn(), await signIn()];
    expect(await logout({ accessToken: a.accessToken, refreshToken: b.refreshToken })).toEqual(DONE);
    expect(world.state.sessions.map(({ reason }) => reason)).toEqual(["LOGOUT", "LOGOUT"]);
  });
  it("ends the other session also when a reuse cannot be recorded, and never hides that reuse", async () => {
    const [a, b] = [await signIn(), await signIn()];
    const next = await rotated(b.refreshToken);
    world.sealing = noKey;
    for (const { accessToken } of [next, a]) await expect(logout({ accessToken, refreshToken: b.refreshToken })).rejects.toMatchObject({ reason: "KEY_UNAVAILABLE" });
    expect(world.state.sessions.map(({ reason }) => reason)).toEqual(["LOGOUT", null]);
  });
  it("fails when an access token cannot end its session", async () => {
    const { accessToken } = await signIn();
    world.recording = () => { throw new Error("no insert"); };
    await expect(logout({ accessToken })).rejects.toThrow("no insert");
    expect([row().revokedAt, world.observed]).toEqual([null, []]);
  });
  it("counts only what it refuses", async () => {
    await logout({ refreshToken: "x" });
    expect(world.refusals).toEqual([]);
    await logout({ accessToken: "x" });
    expect(world.refusals).toEqual(["AUTHENTICATION_ATTEMPT LOGOUT"]);
  });
  it("treats a used refresh token as reuse, also together with a valid access token", async () => {
    const session = await signIn();
    const next = await rotated(session.refreshToken);
    expect(await logout({ accessToken: next.accessToken, refreshToken: session.refreshToken })).toEqual(DONE);
    expect(events()).toEqual(REUSE);
  });
  it.each<[string, (s: SessionCredentials) => object, object]>([
    ["an unknown refresh token", () => ({ refreshToken: "x".repeat(43) }), DONE], ["a malformed refresh token", () => ({ refreshToken: "" }), DONE], ["an invalid access token with an unknown refresh token", () => ({ accessToken: "x", refreshToken: "x" }), DONE],
    ["only an invalid access token", () => ({ accessToken: "x" }), INVALID], ["nothing", () => ({}), INVALID],
    ["only an expired access token", (s) => { world.advance(400); return { accessToken: s.accessToken }; }, EXPIRED],
  ])("answers %s without ending anything", async (_name, command, expected) => {
    expect(await logout(command(await signIn()))).toEqual(expected);
    expect([row().revokedAt, events()]).toEqual([null, []]);
  });
  it("has no rate limit", async () => {
    world.limitCalls.length = 0;
    const session = await signIn();
    world.limitCalls.length = 0;
    await logout(session);
    expect(world.limitCalls).toEqual([]);
  });
});

describe("a login over an existing session", () => {
  const endReplaced = (refreshToken: string) => identity.sessions.endReplaced({ refreshToken }, context);
  it("ends the old session with its own reason and keeps the new one", async () => {
    const [old, fresh] = [await signIn(), await signIn()];
    await endReplaced(old.refreshToken);
    expect(world.state.sessions.map(({ reason }) => reason)).toEqual(["REPLACED", null]);
    expect(await identity.sessions.authenticate(fresh.accessToken)).toMatchObject({ ok: true });
  });
  it("treats a used token as reuse", async () => {
    const old = await signIn();
    await rotated(old.refreshToken);
    await endReplaced(old.refreshToken);
    expect(events()).toEqual(REUSE);
  });
  it("reports a failure and never throws, because the login has succeeded", async () => {
    const old = await signIn();
    await rotated(old.refreshToken);
    world.sealing = noKey;
    await endReplaced(old.refreshToken);
    expect(world.observed.map(({ code }) => code)).toContain("SESSION_NOT_REPLACED");
  });
  it("ignores an unknown token", async () => { await endReplaced("x"); expect([events(), world.observed]).toEqual([[], []]); });
});

describe("a login whose credentials could not be handed over", () => {
  const endUndelivered = (refreshToken: string) => identity.sessions.endUndelivered({ refreshToken }, context);
  it("leaves no session", async () => {
    const [other, lost] = [await signIn(), await signIn()];
    await endUndelivered(lost.refreshToken);
    expect(world.state.sessions.map(({ reason }) => reason)).toEqual([null, "NOT_DELIVERED"]);
    expect(events()).toEqual(["SESSION_REVOKED SUCCESS NOT_DELIVERED"]);
    expect(await identity.sessions.authenticate(other.accessToken)).toMatchObject({ ok: true });
  });
  it("reports a failure of its own and never throws", async () => {
    const lost = await signIn();
    await rotated(lost.refreshToken);
    world.sealing = noKey;
    await endUndelivered(lost.refreshToken);
    expect(world.observed.map(({ code }) => code)).toContain("UNDELIVERED_SESSION_NOT_ENDED");
  });
});

it("gives the time until the absolute deadline by the clock of the database", async () => {
  const session = await signIn();
  expect(session.absoluteExpiresInSeconds).toBe(86_400);
  world.advance(100.5);
  expect((await rotated(session.refreshToken)).absoluteExpiresInSeconds).toBe(86_299);
});

it("counts a failed CSRF check for a transport adapter", () => {
  identity.audit.countCsrfRejection("LOGIN");
  expect(world.refusals).toEqual(["CSRF_REJECTED LOGIN"]);
});

it("after a key rotation, a token verifies for as long as its session can live (A5)", async () => {
  // The last token of the old key, used once more in its last second. The key ends after lifetime, idle timeout and tolerance.
  const from = world.now.getTime();
  const session = await signIn();
  world.claims = (claims) => ({ ...claims, keyUsableUntil: new Date(from + (300 + 1800 + 5) * 1000) });
  world.advance(304);
  await identity.sessions.recordActivity(await principalOf(session));
  world.advance(1799);
  expect(await identity.sessions.authenticate(session.accessToken)).toEqual(EXPIRED);
  world.advance(1);
  expect(await identity.sessions.authenticate(session.accessToken)).toEqual(INVALID);
});

describe("SES-002 activity", () => {
  it("extends once a minute, and nothing else ever does", async () => {
    const session = await signIn();
    const principal = await principalOf(session);
    const before = { ...row() };
    world.advance(59);
    await identity.sessions.recordActivity(principal);
    await identity.sessions.current(principal);
    await identity.sessions.list(principal);
    await rotated(session.refreshToken);
    expect(row()).toEqual(before);
    world.advance(1);
    expect(await identity.sessions.recordActivity(principal)).toBe(true);
    expect(await identity.sessions.recordActivity(principal)).toBe(true);
    expect(row()).toMatchObject({ lastActivityAt: world.now, idleExpiresAt: new Date(world.now.getTime() + 1_800_000) });
  });
  it.each<[string, () => void]>([
    ["expired", () => { Object.assign(row(), { idleExpiresAt: world.now }); }], ["revoked", () => { row().revokedAt = world.now; }], ["outdated", () => { Object.assign(world.only(), { securityVersion: 2 }); }],
  ])("never revives a session that is %s", async (_name, change) => {
    const principal = await principalOf(await signIn());
    world.advance(120);
    change();
    const before = { ...row() };
    expect(await identity.sessions.recordActivity(principal)).toBe(false);
    expect(row()).toEqual(before);
  });
});

describe("a principal", () => {
  it("is refused when it is a copy, also of a real one", async () => {
    const principal = await principalOf(await signIn());
    expect(Object.isFrozen(principal)).toBe(true);
    world.advance(120);
    const before = row().idleExpiresAt;
    world.databaseIsAway = true;
    for (const copy of [{ ...principal }, JSON.parse(JSON.stringify(principal)) as VerifiedPrincipal]) {
      for (const use of [() => identity.sessions.current(copy), () => identity.sessions.list(copy, { limit: 0 }), () => identity.sessions.recordActivity(copy), () => internal.revokeOther(copy, principal.sessionId, context), () => internal.logoutAll(copy, context)]) await expect(use()).rejects.toThrow(TypeError);
    }
    expect([row().idleExpiresAt, row().revokedAt, events()]).toEqual([before, null, []]);
  });
});

describe("the sessions of the owner", () => {
  it("lists live sessions only, newest first, in pages", async () => {
    const sessions: SessionCredentials[] = [];
    for (let i = 0; i < 5; i++) { sessions.push(await signIn()); if (i !== 2) world.advance(1); }
    const ended = sessions[1]?.sessionId;
    Object.assign(world.state.sessions.find(({ sessionId }) => sessionId === ended) ?? {}, { revokedAt: world.now });
    world.state.sessions.push({ ...row(), sessionId: "00000000-0000-4000-8000-000000000000", accountId: "somebody" });
    const principal = await principalOf(sessions[4] as SessionCredentials);
    const seen: string[] = [];
    let cursor: string | undefined;
    do {
      const page = await identity.sessions.list(principal, { limit: 1, ...(cursor !== undefined && { cursor }) });
      if (!page.ok) throw new Error(page.error.code);
      seen.push(...page.value.items.map((item) => item.sessionId));
      expect(page.value.items.map((item) => item.current)).toEqual([item(page) === principal.sessionId]);
      cursor = page.value.nextCursor ?? undefined;
    } while (cursor !== undefined);
    const expected = world.state.sessions.filter((s) => s.accountId === principal.accountId && !s.revokedAt).sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime() || (a.sessionId < b.sessionId ? 1 : -1));
    expect(seen).toEqual(expected.map((s) => s.sessionId));
    expect(seen).toHaveLength(4);
  });
  const item = (page: { value: { items: readonly { sessionId: string }[] } }) => page.value.items[0]?.sessionId;
  it("gives 20 unless asked, and up to 100", async () => {
    const principal = await principalOf(await signIn());
    for (let i = 0; i < 120; i++) world.state.sessions.push({ ...row(), sessionId: `s${String(i)}` });
    const length = async (query?: { limit: number }) => { const page = await identity.sessions.list(principal, query); return page.ok && page.value.items.length; };
    expect([await length(), await length({ limit: 100 })]).toEqual([20, 100]);
  });
  it("shows only what the owner may see", async () => {
    const session = await signIn();
    const current = await identity.sessions.current(await principalOf(session));
    expect(current).toEqual({ ok: true, value: { sessionId: session.sessionId, current: true, deviceName: null, createdAt: row().createdAt, lastActivityAt: row().createdAt, idleExpiresAt: row().idleExpiresAt, absoluteExpiresAt: session.absoluteExpiresAt } });
  });
  it("decides again at this moment, and not by the check of the request", async () => {
    const principal = await principalOf(await signIn());
    row().revokedAt = world.now;
    expect([await identity.sessions.current(principal), await identity.sessions.list(principal)]).toEqual([INVALID, INVALID]);
  });
  it.each([[{ limit: 0 }, ["limit"]], [{ limit: 101 }, ["limit"]], [{ limit: 1.5 }, ["limit"]], [{ limit: NaN }, ["limit"]], [{ cursor: "" }, ["cursor"]], [{ cursor: "zzzzzzzzzz.00000000-0000-4000-8000-000000000000" }, ["cursor"]], [{ cursor: "1.x" }, ["cursor"]], [{ limit: 0, cursor: "x" }, ["limit", "cursor"]]])("refuses %j", async (query, fields) => {
    const principal = await principalOf(await signIn());
    expect(await identity.sessions.list(principal, query)).toEqual({ ok: false, error: { code: "VALIDATION_FAILED", issues: fields.map((field) => ({ field, reason: "MALFORMED" })) } });
  });
});

describe("what needs a grant of M4", () => {
  it("is not on the public module", () => {
    expect(Object.keys(identity.sessions).sort()).toEqual(["authenticate", "current", "endReplaced", "endUndelivered", "list", "logout", "recordActivity", "refresh"]);
  });
  it("ends one other session of the caller, and says nothing about those of others", async () => {
    const [mine, other] = [await signIn(), await signIn()];
    const principal = await principalOf(mine);
    world.state.sessions.push({ ...row(), sessionId: "foreign", accountId: "somebody" });
    for (const id of ["foreign", "missing"]) expect(await internal.revokeOther(principal, id, context)).toBe(false);
    expect(await internal.revokeOther(principal, other.sessionId, context)).toBe(true);
    expect(await internal.revokeOther(principal, other.sessionId, context)).toBe(false);
    world.state.sessions.push({ ...row(), sessionId: "late", idleExpiresAt: world.now });
    expect(await internal.revokeOther(principal, "late", context)).toBe(false);
    world.state.sessions.pop();
    expect(world.state.sessions.map(({ reason }) => reason)).toEqual([null, "REVOKED_BY_OWNER", null]);
    expect(events()).toEqual(["SESSION_REVOKED SUCCESS REVOKED_BY_OWNER"]);
  });
  it("ends all sessions with a new version, and refuses a caller whose session has ended", async () => {
    const [mine] = [await signIn(), await signIn()];
    const principal = await principalOf(mine);
    expect(await internal.logoutAll(principal, context)).toBe(true);
    expect(world.only().securityVersion).toBe(2);
    expect(world.state.sessions.map(({ reason }) => reason)).toEqual(["LOGOUT_ALL", "LOGOUT_ALL"]);
    expect(await internal.logoutAll(principal, context)).toBe(false);
    expect(await internal.revokeOther(principal, mine.sessionId, context)).toBe(false);
  });
  it("offers one function for every change that must sign the user out", async () => {
    for (let i = 0; i < 3; i++) await signIn();
    const before = world.appends;
    await world.ports.unitOfWork.run(async (tx) => { await endEverySession(world.ports, tx, world.only().accountId, "SECURITY_CHANGE", world.now, context); });
    expect([world.only().securityVersion, row().reason, events()]).toEqual([2, "SECURITY_CHANGE", Array.from({ length: 3 }, () => "SESSION_REVOKED SUCCESS SECURITY_CHANGE")]);
    // However many there are, or the change takes too long and fails.
    expect(world.appends - before).toBe(1);
  });
});
