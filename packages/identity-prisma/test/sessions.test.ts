import { randomBytes, randomUUID } from "node:crypto";
import { IdentityUnavailableError, type SessionCredentials, type VerifiedPrincipal } from "@kernovale/identity-core";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { endEverySession } from "../../identity-core/dist/application/sessions.js";
import { createPersistence } from "../src/index.js";
import { clear, clearLimits, CONTEXT, createApi, createDatabase, DONE, EMAIL, PASSWORD, server, type Api, type TestDatabase } from "./support.js";

const INVALID = { ok: false, error: { code: "SESSION_INVALID" } };
const OTHER = "Other@example.test";
const MINUTE = 60_000;
let db: TestDatabase;
let apis: [Api, Api];
/** Another active account with a live session in every test. Nothing that happens to the first may touch it. */
let bystander: SessionCredentials;
beforeAll(async () => { db = await createDatabase(); });
beforeEach(async () => {
  await clear(db);
  apis = [await createApi(db.replica()), await createApi(db.replica())];
  for (const email of [EMAIL, OTHER]) {
    expect(await api().register(email)).toEqual(DONE);
    expect(await api().confirm()).toEqual(DONE);
  }
  bystander = await signIn(OTHER);
  await db.query("TRUNCATE identity.security_events, identity.outbox_messages");
  await clearLimits(db);
});
afterEach(async () => {
  await db.endSessions();
  const [other] = await db.query("SELECT revoked_at, security_version FROM identity.sessions JOIN identity.accounts USING (account_id, security_version) WHERE session_id = $1", [bystander.sessionId]);
  await db.closeReplicas();
  expect(other).toEqual({ revoked_at: null, security_version: 1 });
});
afterAll(() => db.close());

const api = (i = 0): Api => apis[i % 2] as Api;
const times = <T>(n: number, run: (i: number) => Promise<T>) => Promise.all(Array.from({ length: n }, (_, i) => run(i)));
const signIn = async (email = EMAIL): Promise<SessionCredentials> => {
  const result = await api().login(PASSWORD, undefined, email);
  if (!result.ok || result.value.kind !== "AUTHENTICATED") throw new Error("expected a login");
  return result.value.session;
};
const fresh = async () => { const session = await signIn(); await db.query("TRUNCATE identity.security_events"); return session; };
const rotate = async (refreshToken: string) => { const result = await api().refresh(refreshToken); if (!result.ok) throw new Error(result.error.code); return result.value; };
const authenticate = (accessToken: string) => api().identity.sessions.authenticate(accessToken);
const principalOf = async ({ accessToken }: { accessToken: string }): Promise<VerifiedPrincipal> => { const result = await authenticate(accessToken); if (!result.ok) throw new Error(result.error.code); return result.value; };
interface Row extends Record<string, unknown> { revoked_reason: string | null; revoked_at: Date | null; last_activity_at: Date; idle_expires_at: Date; absolute_expires_at: Date; created_at: Date }
const session = async (id: string): Promise<Row> => { const [row] = await db.query<Row>("SELECT * FROM identity.sessions WHERE session_id = $1", [id]); if (!row) throw new Error("no session"); return row; };
const events = async () => (await db.query<{ name: string }>("SELECT concat_ws(' ', event_type, outcome, metadata->>'reason') AS name FROM identity.security_events ORDER BY 1")).map(({ name }) => name);
const notices = async () => (await db.query("SELECT 1 FROM identity.outbox_messages WHERE type = 'REFRESH_TOKEN_REUSE_NOTICE'")).length;
const tokens = async (id: string) => (await db.query<{ n: number; current: number }>("SELECT count(*)::integer AS n, count(*) FILTER (WHERE consumed_at IS NULL)::integer AS current FROM identity.refresh_tokens WHERE session_id = $1", [id]))[0];
const REUSE = ["REFRESH_TOKEN_REUSE_DETECTED FAILURE", "SESSION_REVOKED SUCCESS REFRESH_REUSE"];
const setDeadline = (id: string, sql: string) => db.query(`UPDATE identity.sessions SET ${sql} WHERE session_id = '${id}'`);
/** As if this much time had passed. */
const age = (id: string, interval: string) => setDeadline(id, `created_at = created_at - interval '${interval}', last_activity_at = last_activity_at - interval '${interval}', idle_expires_at = idle_expires_at - interval '${interval}', absolute_expires_at = absolute_expires_at - interval '${interval}'`);
/** Locks a row, runs `start`, waits until it hangs, runs `change` under the lock, then lets go. */
async function whileLocked<T>(lock: string, start: () => Promise<T>, change: string, waiters = 1): Promise<T> {
  const other = await db.session();
  await other.query(lock);
  const result = start();
  result.catch(() => undefined);
  await db.waiting(waiters);
  await other.query(change);
  await other.query("COMMIT");
  return result;
}
const ACCOUNT = `SELECT 1 FROM identity.accounts JOIN identity.account_email_claims USING (account_id) WHERE normalized_email = '${EMAIL.toUpperCase()}' FOR UPDATE OF accounts`;
const ofOwner = `account_id = (SELECT account_id FROM identity.account_email_claims WHERE normalized_email = '${EMAIL.toUpperCase()}')`;

describe("every protected request", () => {
  it("reads session, account and clock in one statement", async () => {
    const mine = await fresh();
    const found = await api().ports.sessionAccess.find(mine.sessionId);
    const row = await session(mine.sessionId);
    expect(found).toMatchObject({ session: { sessionId: mine.sessionId, accountId: row["account_id"], securityVersion: 1, idleTimeoutSeconds: 1800, createdAt: row.created_at, revokedAt: null }, account: { accountId: row["account_id"], status: "ACTIVE", securityVersion: 1 } });
    expect(Math.abs(found.now.getTime() - Date.now())).toBeLessThan(5000);
    expect(await api().ports.sessionAccess.find(randomUUID())).toEqual({ now: expect.any(Date) as Date });
  });
  it.each<[string, string]>([
    ["a revoked session", "UPDATE identity.sessions SET revoked_at = now(), revoked_reason = 'LOGOUT'"], ["the idle deadline", "UPDATE identity.sessions SET created_at = now() - interval '1 hour', last_activity_at = now() - interval '1 hour', idle_expires_at = now()"],
    ["a suspended account", "UPDATE identity.accounts SET status = 'SUSPENDED'"], ["a new security version", "UPDATE identity.accounts SET security_version = 2"],
  ])("is refused after %s, and only that of this account", async (_name, change) => {
    const mine = await fresh();
    const next = await rotate(mine.refreshToken);
    expect(await authenticate(next.accessToken)).toMatchObject({ ok: true });
    await db.query(`${change} WHERE ${ofOwner}`);
    expect([await authenticate(next.accessToken), await api().refresh(next.refreshToken), await api().refresh(mine.refreshToken)]).toEqual([INVALID, INVALID, INVALID]);
    expect(await authenticate(bystander.accessToken)).toMatchObject({ ok: true });
    expect([await events(), await notices()]).toEqual([[], 0]);
  });
  it("is an outage on a server that only reads, because it can lag behind a revocation", async () => {
    const mine = await fresh();
    await db.query(`ALTER ROLE ${server.id}_runtime IN DATABASE ${db.name} SET default_transaction_read_only = on`);
    try {
      const replica = await createApi(db.replica());
      const down = { name: "IdentityUnavailableError", reason: "DATABASE_UNAVAILABLE" };
      await expect(replica.identity.sessions.authenticate(mine.accessToken)).rejects.toMatchObject(down);
      await expect(replica.refresh(mine.refreshToken)).rejects.toMatchObject(down);
      await expect(replica.identity.sessions.logout(mine, CONTEXT)).rejects.toMatchObject(down);
      // It may have been issued a moment ago, and "success" would leave its session alive.
      await expect(replica.identity.sessions.logout({ refreshToken: randomBytes(32).toString("base64url") }, CONTEXT)).rejects.toMatchObject(down);
    } finally { await db.query(`ALTER ROLE ${server.id}_runtime IN DATABASE ${db.name} RESET default_transaction_read_only`); }
  });
  it("is an outage when nobody answers", async () => {
    const url = new URL(db.url("runtime"));
    url.port = "1";
    await expect(db.replica(url.href).sessionAccess.find(randomUUID())).rejects.toMatchObject({ reason: "DATABASE_UNAVAILABLE" });
    await expect(db.replica(url.href).rateLimits.peekFixed("A", randomBytes(32), { limit: 1, windowSeconds: 60 })).rejects.toMatchObject({ reason: "DATABASE_UNAVAILABLE" });
  });
});

describe("refresh", () => {
  it("stores the chain of one family and nothing readable", async () => {
    const mine = await fresh();
    const before = await session(mine.sessionId);
    const next = await rotate(mine.refreshToken);
    const last = await rotate(next.refreshToken);
    expect(await tokens(mine.sessionId)).toEqual({ n: 3, current: 1 });
    expect(await db.query("SELECT 1 FROM identity.refresh_tokens a JOIN identity.refresh_tokens b ON b.previous_token_id = a.refresh_token_id AND b.issued_at = a.consumed_at AND b.session_id = a.session_id")).toHaveLength(2);
    expect(await session(mine.sessionId)).toEqual(before);
    expect(JSON.stringify(await db.query("SELECT * FROM identity.refresh_tokens"))).not.toContain(last.refreshToken);
    expect(await tokens(bystander.sessionId)).toEqual({ n: 1, current: 1 });
  });
  it("lets exactly one of 20 simultaneous uses succeed, and the others end the session once", async () => {
    const mine = await fresh();
    const results = await times(20, (i) => api(i).refresh(mine.refreshToken));
    const won = results.filter((result) => result.ok);
    expect(won.length).toBeLessThanOrEqual(1);
    for (const result of results) if (!result.ok) expect(["SESSION_INVALID", "RATE_LIMIT_EXCEEDED"]).toContain(result.error.code);
    expect([await events(), await notices(), (await session(mine.sessionId)).revoked_reason]).toEqual([REUSE, 1, "REFRESH_REUSE"]);
    expect((await tokens(mine.sessionId))?.n).toBe(2);
  });
  it("ends the session once when 20 used tokens come at the same time", async () => {
    const mine = await fresh();
    const next = await rotate(mine.refreshToken);
    expect(await times(20, (i) => api(i).refresh(mine.refreshToken))).toEqual(Array.from({ length: 20 }, () => INVALID));
    expect([await events(), await notices()]).toEqual([REUSE, 1]);
    expect(await authenticate(next.accessToken)).toEqual(INVALID);
  });
  it.each<[string, string]>([
    ["a revocation", "UPDATE identity.sessions SET revoked_at = now(), revoked_reason = 'LOGOUT'"], ["a new security version", "UPDATE identity.accounts SET security_version = 2"], ["a suspension", "UPDATE identity.accounts SET status = 'SUSPENDED'"],
    ["the idle deadline", "UPDATE identity.sessions SET created_at = now() - interval '1 hour', last_activity_at = now() - interval '1 hour', idle_expires_at = clock_timestamp()"],
  ])("decides by what is true after the wait: %s", async (_name, change) => {
    const mine = await fresh();
    expect(await whileLocked(ACCOUNT, () => api().refresh(mine.refreshToken), `${change} WHERE ${ofOwner}`)).toEqual(INVALID);
    expect([await tokens(mine.sessionId), await events(), await notices()]).toEqual([{ n: 1, current: 1 }, [], 0]);
  });
  it("finds a token that was used while it waited, as reuse", async () => {
    const mine = await fresh();
    const [, used] = await whileLocked(ACCOUNT, () => times(2, (i) => api(i).refresh(mine.refreshToken)).then((all) => [...all].sort((a) => (a.ok ? -1 : 1))), "SELECT 1", 2);
    expect(used).toEqual(INVALID);
    expect(await events()).toEqual(REUSE);
  });
  it("keeps no part of a reuse when the notice cannot be stored, and finds it again", async () => {
    const mine = await fresh();
    await rotate(mine.refreshToken);
    for (let i = 0; i < 2; i++) {
      api().sealing = () => { throw new IdentityUnavailableError("KEY_UNAVAILABLE"); };
      await expect(api().refresh(mine.refreshToken)).rejects.toMatchObject({ reason: "KEY_UNAVAILABLE" });
    }
    expect([await events(), await notices(), (await session(mine.sessionId)).revoked_at]).toEqual([[], 0, null]);
    expect(await db.query("SELECT scope, count FROM identity.rate_limit_buckets WHERE scope = 'REUSE_FAILED_SESSION'")).toEqual([{ scope: "REUSE_FAILED_SESSION", count: 2 }]);
    api().sealing = () => undefined;
    expect(await api(1).refresh(mine.refreshToken)).toEqual(INVALID);
    expect([await events(), await notices()]).toEqual([REUSE, 1]);
    expect(await db.query("SELECT 1 FROM identity.security_events WHERE trace_id = 'trace'")).toHaveLength(2);
  });
  it("counts and reports it as well when the database refuses the notice", async () => {
    const mine = await fresh();
    await rotate(mine.refreshToken);
    const role = `${server.id}_runtime`;
    await db.query(`REVOKE INSERT ON identity.outbox_messages FROM ${role}`);
    try { await expect(api().refresh(mine.refreshToken)).rejects.toMatchObject({ name: "IdentityDatabaseError" }); } finally { await db.query(`GRANT INSERT ON identity.outbox_messages TO ${role}`); }
    expect(await db.query("SELECT count FROM identity.rate_limit_buckets WHERE scope = 'REUSE_FAILED_SESSION'")).toEqual([{ count: 1 }]);
    expect([api().observed, await events(), (await session(mine.sessionId)).revoked_at]).toEqual([["REUSE_NOT_RECORDED"], [], null]);
  });
  it("stops after ten such failures, on every replica and without waiting for the account", async () => {
    const mine = await fresh();
    await rotate(mine.refreshToken);
    for (const one of apis) one.sealing = () => { throw new IdentityUnavailableError("KEY_UNAVAILABLE"); };
    for (let i = 0; i < 10; i++) await expect(api(i).refresh(mine.refreshToken)).rejects.toMatchObject({ reason: "KEY_UNAVAILABLE" });
    const other = await db.session();
    await other.query(ACCOUNT);
    for (const one of apis) expect(await one.refresh(mine.refreshToken)).toMatchObject({ error: { code: "RATE_LIMIT_EXCEEDED" } });
    await expect(api().identity.sessions.logout({ refreshToken: mine.refreshToken }, CONTEXT)).rejects.toMatchObject({ reason: "KEY_UNAVAILABLE" });
  });
  it("takes no lock for a token of an ended session, so that nobody can block an account with it", async () => {
    const mine = await fresh();
    await rotate(mine.refreshToken);
    await api().identity.sessions.logout({ accessToken: mine.accessToken }, CONTEXT);
    const other = await db.session();
    await other.query(ACCOUNT);
    expect([await api().refresh(mine.refreshToken), await api().refresh(randomBytes(32).toString("base64url")), await api().identity.sessions.logout({ refreshToken: mine.refreshToken }, CONTEXT)]).toEqual([INVALID, INVALID, DONE]);
  });
  it("keeps the old token when signing fails, which is the last step", async () => {
    const mine = await fresh();
    api().signing = () => Promise.reject(new IdentityUnavailableError("KEY_UNAVAILABLE"));
    await expect(api().refresh(mine.refreshToken)).rejects.toMatchObject({ reason: "KEY_UNAVAILABLE" });
    await expect(api().login()).rejects.toMatchObject({ reason: "KEY_UNAVAILABLE" });
    expect([await tokens(mine.sessionId), await db.query(`SELECT 1 FROM identity.sessions WHERE ${ofOwner}`), await events()]).toEqual([{ n: 1, current: 1 }, [expect.anything()], []]);
    expect(await api(1).refresh(mine.refreshToken)).toMatchObject({ ok: true });
  });
  it("writes no time before the one it follows after the clock stepped back", async () => {
    const mine = await fresh();
    await db.query("UPDATE identity.refresh_tokens SET issued_at = issued_at + interval '3 seconds' WHERE session_id = $1", [mine.sessionId]);
    await setDeadline(mine.sessionId, "created_at = created_at + interval '3 seconds', last_activity_at = last_activity_at + interval '3 seconds'");
    const next = await rotate(mine.refreshToken);
    await api().identity.sessions.recordActivity(await principalOf(next));
    await api().identity.sessions.logout({ refreshToken: next.refreshToken }, CONTEXT);
    const { revoked_at: revokedAt, last_activity_at: lastActivityAt } = await session(mine.sessionId);
    expect(revokedAt).toEqual(lastActivityAt);
  });
});

describe("the clock", () => {
  it.each([["Asia/Taipei", "ISO, MDY"], ["America/New_York", "ISO, MDY"], ["UTC", "German, DMY"]])("is right when the server uses %s and %s", async (zone, style) => {
    const role = `ALTER ROLE ${server.id}_runtime IN DATABASE ${db.name}`;
    await db.query(`${role} SET TimeZone = '${zone}'`);
    await db.query(`${role} SET DateStyle = '${style}'`);
    try {
      const near = (time: Date | undefined, expected: number) => { expect(Math.abs((time?.getTime() ?? NaN) - expected)).toBeLessThan(5000); };
      const elsewhere = await createApi(db.replica());
      near(await elsewhere.ports.unitOfWork.run((tx) => tx.now()), Date.now());
      const login = await elsewhere.login();
      if (!login.ok || login.value.kind !== "AUTHENTICATED") throw new Error("expected a login");
      const mine = login.value.session;
      near(mine.absoluteExpiresAt, Date.now() + 24 * 60 * MINUTE);
      near((await elsewhere.ports.sessionAccess.find(mine.sessionId)).now, Date.now());
      near((await session(mine.sessionId)).created_at, Date.now());
      near((await db.query<{ at: Date }>("SELECT max(occurred_at) AS at FROM identity.security_events"))[0]?.at, Date.now());
      expect(await elsewhere.refresh(mine.refreshToken)).toMatchObject({ ok: true });
    } finally { for (const name of ["TimeZone", "DateStyle"]) await db.query(`${role} RESET ${name}`); }
  });
});

describe("activity", () => {
  it("waits for no lock while nothing is due", async () => {
    const mine = await fresh();
    const principal = await principalOf(mine);
    const other = await db.session();
    await other.query(`SELECT 1 FROM identity.sessions WHERE session_id = '${mine.sessionId}' FOR UPDATE`);
    expect(await api().identity.sessions.recordActivity(principal)).toBe(true);
  }, 8000);
  it("does not call a session ended that another request is extending", async () => {
    const mine = await fresh();
    const principal = await principalOf(mine);
    await age(mine.sessionId, "31 minutes");
    expect(await whileLocked(`SELECT 1 FROM identity.sessions WHERE session_id = '${mine.sessionId}' FOR UPDATE`, () => api().identity.sessions.recordActivity(principal),
      `UPDATE identity.sessions SET last_activity_at = now(), idle_expires_at = now() + interval '30 minutes' WHERE session_id = '${mine.sessionId}'`)).toBe(true);
  });
  it("extends the session and nothing else, at most once a minute", async () => {
    const mine = await fresh();
    const principal = await principalOf(mine);
    const record = () => api().identity.sessions.recordActivity(principal);
    const before = await session(mine.sessionId);
    await record();
    expect(await session(mine.sessionId)).toEqual(before);
    await age(mine.sessionId, "61 seconds");
    await Promise.all([record(), record(), record()]);
    const after = await session(mine.sessionId);
    expect(after.last_activity_at.getTime()).toBeGreaterThan(before.last_activity_at.getTime() - 1);
    expect(after.idle_expires_at.getTime() - after.last_activity_at.getTime()).toBe(30 * MINUTE);
    expect(after.absolute_expires_at.getTime()).toBe(before.absolute_expires_at.getTime() - 61_000);
    await record();
    expect(await session(mine.sessionId)).toEqual(after);
  });
  it("never passes the absolute deadline", async () => {
    const mine = await fresh();
    const principal = await principalOf(mine);
    await age(mine.sessionId, "29 minutes");
    await setDeadline(mine.sessionId, "absolute_expires_at = idle_expires_at + interval '1 second'");
    await api().identity.sessions.recordActivity(principal);
    const row = await session(mine.sessionId);
    expect(row.idle_expires_at).toEqual(row.absolute_expires_at);
  });
  it.each<[string, string]>([
    ["only waited for a lock while the deadline passed", "SELECT pg_sleep(0.4)"],
    ["was revoked meanwhile", "UPDATE identity.sessions SET revoked_at = now(), revoked_reason = 'LOGOUT'"],
  ])("never revives a session that %s", async (_name, change) => {
    const mine = await fresh();
    const principal = await principalOf(mine);
    await age(mine.sessionId, "10 minutes");
    await setDeadline(mine.sessionId, "idle_expires_at = clock_timestamp() + interval '300 milliseconds'");
    const before = await session(mine.sessionId);
    expect(await whileLocked(`SELECT 1 FROM identity.sessions WHERE session_id = '${mine.sessionId}' FOR UPDATE`, () => api().identity.sessions.recordActivity(principal), change.startsWith("UPDATE") ? `${change} WHERE session_id = '${mine.sessionId}'` : change)).toBe(false);
    expect(await session(mine.sessionId)).toMatchObject({ idle_expires_at: before.idle_expires_at, last_activity_at: before.last_activity_at });
  });
  it("does not wait for the account, which a slow login can hold", async () => {
    const mine = await fresh();
    const principal = await principalOf(mine);
    await age(mine.sessionId, "2 minutes");
    const other = await db.session();
    await other.query(ACCOUNT);
    await api().identity.sessions.recordActivity(principal);
    expect((await session(mine.sessionId)).last_activity_at.getTime()).toBeGreaterThan(Date.now() - MINUTE);
  });
  it("does nothing under a security version that is new", async () => {
    const mine = await fresh();
    const principal = await principalOf(mine);
    await age(mine.sessionId, "2 minutes");
    await db.query(`UPDATE identity.accounts SET security_version = 2 WHERE ${ofOwner}`);
    const before = await session(mine.sessionId);
    await api().identity.sessions.recordActivity(principal);
    expect(await session(mine.sessionId)).toEqual(before);
  });
});

describe("ending sessions", () => {
  it("logout ends one session, with one event, however often it is sent", async () => {
    const [mine, second] = [await signIn(), await fresh()];
    expect(await times(10, (i) => api(i).identity.sessions.logout(i % 2 ? { accessToken: mine.accessToken } : { refreshToken: mine.refreshToken }, CONTEXT))).toEqual(Array.from({ length: 10 }, () => DONE));
    expect(await events()).toEqual(["SESSION_REVOKED SUCCESS LOGOUT"]);
    expect(await db.query("SELECT 1 FROM identity.security_events WHERE session_id = $1 AND trace_id = 'trace'", [mine.sessionId])).toHaveLength(1);
    expect((await session(second.sessionId)).revoked_at).toBeNull();
  });
  it("logout and refresh at the same time never leave a session that works", async () => {
    for (let round = 0; round < 10; round++) {
      const mine = await fresh();
      const [refreshed, out] = await Promise.all([api().refresh(mine.refreshToken), api(1).identity.sessions.logout({ refreshToken: mine.refreshToken }, CONTEXT)]);
      expect(out).toEqual(DONE);
      if (refreshed.ok) expect(await authenticate(refreshed.value.accessToken)).toEqual(INVALID);
      expect(["LOGOUT", "REFRESH_REUSE"]).toContain((await session(mine.sessionId)).revoked_reason);
      await clearLimits(db);
    }
  });
  it("logout by access token waits for the account, like every other change of a session", async () => {
    const mine = await fresh();
    expect(await whileLocked(ACCOUNT, () => api().identity.sessions.logout({ accessToken: mine.accessToken }, CONTEXT), "SELECT 1")).toEqual(DONE);
    expect(await events()).toEqual(["SESSION_REVOKED SUCCESS LOGOUT"]);
  });
  it("one other session, and never one of somebody else", async () => {
    const [mine, second] = [await signIn(), await fresh()];
    const principal = await principalOf(mine);
    const end = (id: string, i = 0) => api(i).internal.revokeOther(principal, id, CONTEXT);
    expect([await end(bystander.sessionId), await end(randomUUID())]).toEqual([false, false]);
    expect((await times(5, (i) => end(second.sessionId, i))).filter(Boolean)).toHaveLength(1);
    expect(await events()).toEqual(["SESSION_REVOKED SUCCESS REVOKED_BY_OWNER"]);
    expect(await authenticate(mine.accessToken)).toMatchObject({ ok: true });
  });
  it("all sessions, with a new version, and no event for one that had ended before", async () => {
    const [gone, late, mine] = [await signIn(), await signIn(), await fresh()];
    await api().identity.sessions.logout({ accessToken: gone.accessToken }, CONTEXT);
    await age(late.sessionId, "31 minutes");
    const principal = await principalOf(mine);
    expect(await api().internal.logoutAll(principal, CONTEXT)).toBe(true);
    expect([(await session(gone.sessionId)).revoked_reason, (await session(late.sessionId)).revoked_reason, (await session(mine.sessionId)).revoked_reason]).toEqual(["LOGOUT", null, "LOGOUT_ALL"]);
    expect(await events()).toEqual(["SESSION_REVOKED SUCCESS LOGOUT", "SESSION_REVOKED SUCCESS LOGOUT_ALL"]);
    expect(await db.query(`SELECT security_version FROM identity.accounts WHERE ${ofOwner}`)).toEqual([{ security_version: 2 }]);
    expect(await api().internal.logoutAll(principal, CONTEXT)).toBe(false);
  });
  it("all of very many sessions, or somebody with the password could prevent it by signing in often", async () => {
    const mine = await fresh();
    const principal = await principalOf(mine);
    await db.query(`INSERT INTO identity.sessions (session_id, account_id, security_version, primary_method, created_at, last_activity_at, idle_timeout_seconds, idle_expires_at, absolute_expires_at)
      SELECT gen_random_uuid(), account_id, 1, 'PASSWORD', created_at, last_activity_at, 1800, idle_expires_at, absolute_expires_at FROM identity.sessions, generate_series(1, 20000) WHERE session_id = $1`, [mine.sessionId]);
    expect(await api().internal.logoutAll(principal, CONTEXT)).toBe(true);
    expect(await db.query(`SELECT count(DISTINCT session_id)::integer AS n FROM identity.security_events WHERE event_type = 'SESSION_REVOKED' AND outcome = 'SUCCESS' AND metadata = '{"reason": "LOGOUT_ALL"}' AND trace_id = 'trace' AND subject_account_id = $1`, [principal.accountId])).toEqual([{ n: 20001 }]);
    expect(await db.query(`SELECT 1 FROM identity.sessions WHERE ${ofOwner} AND revoked_at IS NULL`)).toEqual([]);
  }, 30_000);
  it("a login that waited for the change gets a session of the new version or none", async () => {
    await fresh();
    const other = await db.session();
    await other.query(ACCOUNT);
    const login = api().login();
    await db.waiting(1);
    await other.query(`UPDATE identity.accounts SET security_version = 2 WHERE ${ofOwner}`);
    await other.query("COMMIT");
    expect(await login).toEqual({ ok: false, error: { code: "AUTHENTICATION_FAILED" } });
  });
  it("refresh, login, logout, activity and a security change together end in one consistent state", async () => {
    const mine = await fresh();
    const principal = await principalOf(mine);
    await age(mine.sessionId, "2 minutes");
    const ports = api().ports;
    await Promise.all([api().refresh(mine.refreshToken), api(1).login(), api(1).identity.sessions.recordActivity(principal), api().identity.sessions.logout({ accessToken: mine.accessToken }, CONTEXT),
      ports.unitOfWork.run(async (tx) => { await tx.accounts.lock(principal.accountId); await endEverySession(ports, tx, principal.accountId, "SECURITY_CHANGE", await tx.now(), CONTEXT); })]);
    expect(await authenticate(mine.accessToken)).toEqual(INVALID);
    expect(await db.query(`SELECT 1 FROM identity.sessions s JOIN identity.accounts a USING (account_id) WHERE s.revoked_at IS NULL AND s.security_version <> a.security_version`)).toEqual([]);
  });
});

describe("the list", () => {
  it("hides a session of an older version, also if nothing revoked it", async () => {
    const [, mine] = [await signIn(), await signIn()];
    await db.query(`UPDATE identity.accounts SET security_version = 2 WHERE ${ofOwner}`);
    await setDeadline(mine.sessionId, "security_version = 2");
    const page = await api().identity.sessions.list(await principalOf(mine));
    expect(page.ok && page.value.items.map(({ sessionId }) => sessionId)).toEqual([mine.sessionId]);
  });
  it("shows live sessions of the caller only, newest first, in pages that lose none", async () => {
    const made: SessionCredentials[] = [];
    for (let i = 0; i < 7; i++) made.push(await signIn());
    // Three of the same moment, so that the ID has to decide.
    await db.query(`UPDATE identity.sessions SET created_at = (SELECT min(created_at) FROM identity.sessions WHERE ${ofOwner}) WHERE ${ofOwner} AND session_id IN ($1, $2, $3)`, [made[1]?.sessionId, made[2]?.sessionId, made[3]?.sessionId]);
    await age(made[4]?.sessionId ?? "", "31 minutes");
    await api().identity.sessions.logout({ accessToken: made[5]?.accessToken ?? "" }, CONTEXT);
    const principal = await principalOf(made[6] as SessionCredentials);
    const seen: string[] = [];
    for (let cursor: string | undefined; ;) {
      const page = await api().identity.sessions.list(principal, { limit: 2, ...(cursor !== undefined && { cursor }) });
      if (!page.ok) throw new Error(page.error.code);
      seen.push(...page.value.items.map((item) => item.sessionId));
      if (page.value.nextCursor === null) break;
      cursor = page.value.nextCursor;
    }
    expect(seen).toEqual((await db.query<{ id: string }>(`SELECT session_id AS id FROM identity.sessions WHERE ${ofOwner} AND session_id <> ALL($1) ORDER BY created_at DESC, session_id DESC`, [[made[4]?.sessionId, made[5]?.sessionId]])).map(({ id }) => id));
    expect(seen).toHaveLength(5);
  });
});

describe("counts of refused requests", () => {
  const counts = () => db.query("SELECT event_type, scope, sum(count)::integer AS n FROM identity.rejection_counts GROUP BY 1, 2 ORDER BY 1, 2");
  it("are written together, whatever caused them", async () => {
    await api().login(PASSWORD, undefined, "nobody@example.test");
    await api().refresh("x");
    for (let i = 0; i < 3; i++) await api().register("limited@example.test");
    await db.closeReplicas();
    expect(await counts()).toEqual([{ event_type: "AUTHENTICATION_ATTEMPT", scope: "LOGIN", n: 1 }, { event_type: "AUTHENTICATION_ATTEMPT", scope: "REFRESH", n: 1 },
      // The address limit refuses without telling the client. It counts all the same.
      { event_type: "RATE_LIMIT_EXCEEDED", scope: expect.stringMatching(/^EMAIL/) as string, n: 2 }]);
  });
  it("cost one write a second in a flood, and lose none on several replicas", async () => {
    await db.closeReplicas();
    await db.query("SELECT pg_stat_reset_single_table_counters('identity.rejection_counts'::regclass)");
    let added = 0;
    const started = Date.now();
    const parts = [db.replica(), db.replica()];
    while (Date.now() - started < 2500) {
      for (const { refusals } of parts) for (let i = 0; i < 100; i++) { refusals.add("RATE_LIMIT_EXCEEDED", "LOGIN_IP"); refusals.add("AUTHENTICATION_ATTEMPT", "LOGIN"); }
      await new Promise((done) => { setTimeout(done, 5); });
      added += 200;
    }
    await db.closeReplicas();
    expect((await counts()).map((row) => row["n"])).toEqual([added, added]);
    // Two replicas with two rows each, once a second and once at the end. A connection reports its statistics when it closes.
    const writes = async () => (await db.query<{ n: number }>("SELECT (n_tup_ins + n_tup_upd)::integer AS n FROM pg_stat_user_tables WHERE relname = 'rejection_counts'"))[0]?.n;
    await expect.poll(writes, { timeout: 5000 }).toBeGreaterThanOrEqual(4);
    // When a new minute begins meanwhile, each replica can write two rows more.
    expect(await writes()).toBeLessThanOrEqual(2 * 2 * 4 + 2 * 2);
  });
  it("wait while the database is away and arrive when it returns, without disturbing anybody", async () => {
    const role = `${server.id}_runtime`;
    const { refusals } = db.replica();
    await db.query(`REVOKE INSERT ON identity.rejection_counts FROM ${role}`);
    try {
      refusals.add("RATE_LIMIT_EXCEEDED", "LOGIN_IP");
      refusals.add("RATE_LIMIT_EXCEEDED", "LOGIN_IP");
      // Nothing is refused later, so only the writer itself can try again.
      await new Promise((done) => { setTimeout(done, 1300); });
      expect(await counts()).toEqual([]);
    } finally { await db.query(`GRANT INSERT ON identity.rejection_counts TO ${role}`); }
    await expect.poll(counts, { timeout: 5000 }).toEqual([{ event_type: "RATE_LIMIT_EXCEEDED", scope: "LOGIN_IP", n: 2 }]);
  });
  it("keep what arrives during a failed write, report the failure once, and end with the process", async () => {
    const observed: string[] = [];
    const persistence = createPersistence({ connectionString: db.url("runtime"), observe: ({ code }) => { observed.push(code); throw new Error("broken logger"); } });
    const { refusals } = persistence;
    const other = await db.session();
    await other.query("LOCK TABLE identity.rejection_counts IN ACCESS EXCLUSIVE MODE");
    refusals.add("RATE_LIMIT_EXCEEDED", "LOGIN_IP");
    await db.waiting(1);
    refusals.add("RATE_LIMIT_EXCEEDED", "LOGIN_IP");
    const breakOff = () => db.query("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'");
    await breakOff();
    await expect.poll(() => observed).toEqual(["REFUSALS_NOT_WRITTEN"]);
    await db.waiting(1);
    await breakOff();
    await new Promise((done) => { setTimeout(done, 300); });
    // The next write waits as well. `close` has to wait for it, and writes what came later.
    await db.waiting(1);
    refusals.add("RATE_LIMIT_EXCEEDED", "LOGIN_IP");
    const closed = persistence.close();
    refusals.add("RATE_LIMIT_EXCEEDED", "LOGIN_IP");
    await other.query("COMMIT");
    await closed;
    expect(await counts()).toEqual([{ event_type: "RATE_LIMIT_EXCEEDED", scope: "LOGIN_IP", n: 3 }]);
    refusals.add("RATE_LIMIT_EXCEEDED", "LOGIN_IP");
    await new Promise((done) => { setTimeout(done, 1300); });
    expect([(await counts())[0]?.["n"], observed]).toEqual([3, ["REFUSALS_NOT_WRITTEN"]]);
  });
});

it("reports every outage of the counts, also the last one, and then stops", async () => {
  const observed: string[] = [];
  const persistence = createPersistence({ connectionString: db.url("runtime"), observe: ({ code }) => { observed.push(code); } });
  const count = () => { persistence.refusals.add("RATE_LIMIT_EXCEEDED", "LOGIN_IP"); };
  const waiting = async () => (await db.query<{ pid: number }>("SELECT pid FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'")).length;
  const outage = async (during: () => void = () => undefined) => {
    const other = await db.session();
    await other.query("LOCK TABLE identity.rejection_counts IN ACCESS EXCLUSIVE MODE");
    count();
    await db.waiting(1);
    during();
    await db.query("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'");
    return other;
  };
  for (const n of [1, 2]) {
    await (await outage()).query("COMMIT");
    await expect.poll(async () => (await db.query("SELECT sum(count)::integer AS n FROM identity.rejection_counts"))[0]?.["n"], { timeout: 5000 }).toBe(n);
  }
  const state: { closed?: Promise<void> } = {};
  await outage(() => { state.closed = persistence.close(); });
  // The last attempt of `close` fails as well.
  await db.waiting(1);
  await db.query("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'");
  await state.closed;
  expect(observed).toEqual(Array.from({ length: 4 }, () => "REFUSALS_NOT_WRITTEN"));
  await new Promise((done) => { setTimeout(done, 1300); });
  expect(await waiting()).toBe(0);
});
it("closes only after a count that is being written", async () => {
  const persistence = createPersistence({ connectionString: db.url("runtime") });
  const other = await db.session();
  await other.query("LOCK TABLE identity.rejection_counts IN ACCESS EXCLUSIVE MODE");
  persistence.refusals.add("RATE_LIMIT_EXCEEDED", "LOGIN_IP");
  await db.waiting(1);
  const state = { closed: false };
  const closed = persistence.close().then(() => { state.closed = true; });
  await new Promise((done) => { setTimeout(done, 200); });
  expect(state.closed).toBe(false);
  await other.query("COMMIT");
  await closed;
  expect(await db.query("SELECT count::integer FROM identity.rejection_counts")).toEqual([{ count: 1 }]);
});
it("peeks at a limit without counting, and agrees with the one that counts", async () => {
  const { rateLimits } = db.replica();
  const [id, rule] = [randomBytes(32), { limit: 2, windowSeconds: 60 }];
  for (const allowed of [true, true, false]) {
    for (let i = 0; i < 3; i++) expect((await rateLimits.peekFixed("A", id, rule)).allowed).toBe(allowed);
    if (allowed) await rateLimits.takeFixed("A", id, rule);
  }
  const refused = await rateLimits.peekFixed("A", id, rule);
  expect(refused.retryAfterSeconds).toBeGreaterThan(0);
  expect(refused.retryAfterSeconds).toBeLessThanOrEqual(60);
  expect([(await rateLimits.peekFixed("A", randomBytes(32), rule)).allowed, (await rateLimits.peekFixed("B", id, rule)).allowed]).toEqual([true, true]);
  await db.query("UPDATE identity.rate_limit_buckets SET window_start = window_start - interval '1 minute', window_end = window_end - interval '1 minute'");
  expect((await rateLimits.peekFixed("A", id, rule)).allowed).toBe(true);
});
