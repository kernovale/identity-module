import { randomUUID } from "node:crypto";
import { setTimeout as sleep } from "node:timers/promises";
import type { IdentityModule, SessionCredentials } from "@kernovale/identity-core";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { clear, clearLimits, CONTEXT, createApi, createDatabase, DONE, FAILED, HASH, linkMode, PASSWORD, server, type Api, type TestDatabase } from "./support.js";

const WRONG = "a different long phrase";
const OTHER = "Other@example.test";
let db: TestDatabase;
let apis: [Api, Api];
beforeAll(async () => { db = await createDatabase(); });
beforeEach(async () => {
  await clear(db);
  apis = [await createApi(db.replica()), await createApi(db.replica())];
  expect(await api().register()).toEqual(DONE);
  expect(await api().confirm()).toEqual(DONE);
  await db.query("TRUNCATE identity.security_events");
  await clearLimits(db);
});
afterEach(async () => { await db.endSessions(); await db.closeReplicas(); });
afterAll(() => db.close());

type Login = Awaited<ReturnType<IdentityModule["authentication"]["login"]>>;
const api = (i = 0): Api => apis[i % 2] as Api;
const times = <T>(n: number, run: (i: number) => Promise<T>) => Promise.all(Array.from({ length: n }, (_, i) => run(i)));
const sessionOf = (result: Login): SessionCredentials => {
  if (!result.ok || result.value.kind !== "AUTHENTICATED") throw new Error("expected a login");
  return result.value.session;
};
/** A second active account. Conditions on the account are missed easily when a test has only one. */
const addOther = async () => {
  expect(await api().register(OTHER)).toEqual(DONE);
  expect(await api().confirm()).toEqual(DONE);
};
const signIn = async (deviceToken?: string) => sessionOf(await api().login(PASSWORD, deviceToken));
const count = async (sql: string) => (await db.query(sql)).length;
const events = async () => Object.fromEntries((await db.query<{ name: string; n: number }>("SELECT event_type || ' ' || outcome AS name, count(*)::integer AS n FROM identity.security_events GROUP BY 1")).map(({ name, n }) => [name, n]));
interface Counter extends Record<string, unknown> { device_id: string | null; failures: number; lock_level: number; locked: boolean }
const counters = () => db.query<Counter>("SELECT device_id, cardinality(recent_failures) AS failures, lock_level, coalesce(locked_until > now(), false) AS locked FROM identity.authentication_lockouts ORDER BY device_id NULLS FIRST");
const endLock = () => db.query("UPDATE identity.authentication_lockouts SET locked_until = now() - interval '1 second' WHERE locked_until IS NOT NULL");
/** Locks the account, runs `start`, waits until `waiters` connections hang, runs `change` under the lock, then lets go. */
async function whileLocked<T>(start: () => Promise<T>, change: string | (() => Promise<void>), waiters = 1): Promise<T> {
  const session = await db.session();
  await session.query("SELECT 1 FROM identity.accounts FOR UPDATE");
  const result = start();
  result.catch(() => undefined);
  await db.waiting(waiters);
  if (typeof change === "string") await session.query(change); else await change();
  await session.query("COMMIT");
  return result;
}

describe("a completed login", () => {
  it("stores session, token, device and events together", async () => {
    const session = await signIn();
    expect(await db.query(`SELECT s.session_id, s.primary_method, s.security_version, s.revoked_at, s.created_at = s.last_activity_at AS fresh, s.created_at = t.issued_at AS same_time, octet_length(t.token_digest) AS size,
      extract(epoch FROM s.idle_expires_at - s.created_at)::integer AS idle, extract(epoch FROM s.absolute_expires_at - s.created_at)::integer AS absolute, t.previous_token_id, t.consumed_at
      FROM identity.sessions s JOIN identity.refresh_tokens t USING (session_id)`))
      .toEqual([{ session_id: session.sessionId, primary_method: "PASSWORD", security_version: 1, revoked_at: null, fresh: true, same_time: true, size: 32, idle: 1800, absolute: 86_400, previous_token_id: null, consumed_at: null }]);
    expect(await db.query("SELECT extract(epoch FROM expires_at - created_at)::integer AS age FROM identity.familiar_devices")).toEqual([{ age: 90 * 86_400 }]);
    expect(await events()).toEqual({ "AUTHENTICATION_ATTEMPT SUCCESS": 1, "SESSION_CREATED SUCCESS": 1 });
    expect(await count(`SELECT 1 FROM identity.security_events JOIN identity.accounts ON account_id = subject_account_id WHERE session_id = '${session.sessionId}' AND trace_id = 'trace'`)).toBe(2);
  });

  it("stores the device name, the current security version, and why an attempt failed", async () => {
    await db.query("UPDATE identity.accounts SET security_version = 7");
    const named = await api().identity.authentication.login({ email: "owner@example.test", password: PASSWORD, deviceName: "Work laptop" }, CONTEXT);
    const { deviceToken } = sessionOf(named);
    expect(await db.query("SELECT s.device_name, s.security_version AS session, d.security_version AS device FROM identity.sessions s JOIN identity.familiar_devices d USING (account_id)"))
      .toEqual([{ device_name: "Work laptop", session: 7, device: 7 }]);
    expect((await signIn(deviceToken)).deviceToken).toBe(deviceToken);
    await api().login(WRONG);
    expect(await db.query("SELECT metadata->>'reason' AS reason FROM identity.security_events WHERE outcome = 'FAILURE'")).toEqual([{ reason: "WRONG_PASSWORD" }]);
  });

  it("gives every one of 20 simultaneous logins its own session and device", async () => {
    const sessions = (await times(20, (i) => api(i).login())).map(sessionOf);
    for (const key of ["sessionId", "refreshToken", "deviceToken"] as const) expect(new Set(sessions.map((session) => session[key])).size).toBe(20);
    expect([await count("SELECT 1 FROM identity.sessions"), await count("SELECT 1 FROM identity.familiar_devices")]).toEqual([20, 20]);
  });

  it("keeps nothing when the last part fails", async () => {
    await api().login(WRONG);
    const role = `${server.id}_runtime`;
    await db.query(`REVOKE INSERT ON identity.refresh_tokens FROM ${role}`);
    try { await expect(api().login()).rejects.toMatchObject({ name: "IdentityDatabaseError" }); } finally { await db.query(`GRANT INSERT ON identity.refresh_tokens TO ${role}`); }
    expect([await count("SELECT 1 FROM identity.sessions"), await count("SELECT 1 FROM identity.familiar_devices")]).toEqual([0, 0]);
    expect(await counters()).toMatchObject([{ failures: 1 }]);
    expect(await events()).toEqual({ "AUTHENTICATION_ATTEMPT FAILURE": 1 });
  });

  it("hashes while no transaction is open", async () => {
    const open: number[] = [];
    api().hashing = async () => { open.push(await count("SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND xact_start IS NOT NULL AND pid <> pg_backend_pid()")); };
    await signIn();
    expect(open).toEqual([0]);
  });

  it("counts 30 a minute for one client across two replicas", async () => {
    const results = await times(40, (i) => api(i).login(PASSWORD, undefined, `nobody${String(i)}@example.test`));
    // At most one minute boundary can lie between them.
    const limited = results.filter((result) => !result.ok && result.error.code === "RATE_LIMIT_EXCEEDED");
    const windows = await count("SELECT 1 FROM identity.rate_limit_buckets WHERE scope = 'LOGIN_IP'");
    expect(limited).toHaveLength(windows === 1 ? 10 : 0);
  });
});

describe("failures at the same time", () => {
  it("20 wrong passwords on two replicas count five times and lock once", async () => {
    expect(await whileLocked(() => times(20, (i) => api(i).login(WRONG)), () => Promise.resolve(), 15)).toEqual(Array(20).fill(FAILED));
    expect(await counters()).toEqual([{ device_id: null, failures: 0, lock_level: 1, locked: true }]);
    expect(await events()).toEqual({ "AUTHENTICATION_ATTEMPT FAILURE": 5, "AUTHENTICATION_LOCKED SUCCESS": 1 });
  });

  it("a right password that was checked before the lock, but is judged after it, signs nobody in", async () => {
    let go: () => void = () => undefined;
    const held = new Promise<void>((done) => { go = done; });
    const checked = new Promise<void>((done) => { api(1).hashing = () => { done(); return held; }; });
    const late = api(1).login();
    await checked;
    await times(5, () => api(0).login(WRONG));
    go();
    expect(await late).toEqual(FAILED);
    expect(await count("SELECT 1 FROM identity.sessions")).toBe(0);
    expect(await counters()).toMatchObject([{ lock_level: 1, locked: true }]);
  });

  it("reads the clock after the account lock: a lock that ends during the wait is over", async () => {
    await times(5, () => api().login(WRONG));
    await db.query("UPDATE identity.authentication_lockouts SET locked_until = clock_timestamp() + interval '600 milliseconds'");
    expect(await whileLocked(() => api().login(), () => sleep(700))).toMatchObject({ ok: true });
  });

  it.each([
    ["the password", "UPDATE identity.password_credentials SET revision = revision + 1"],
    ["the security version", "UPDATE identity.accounts SET security_version = security_version + 1"],
    ["the status", "UPDATE identity.accounts SET status = 'SUSPENDED'"],
  ])("when %s changes meanwhile, a late success signs nobody in and a late failure does not count", async (_name, change) => {
    expect(await whileLocked(() => Promise.all([api(0).login(), api(1).login(WRONG)]), change, 2)).toEqual([FAILED, FAILED]);
    expect([await count("SELECT 1 FROM identity.sessions"), await counters(), await events()]).toEqual([0, [], {}]);
  });

  it("locks for 1, 2, 4, 8, 15 and 15 minutes", async () => {
    const minutes: unknown[] = [];
    for (let lock = 0; lock < 6; lock++) {
      await clearLimits(db);
      for (let i = 0; i < 5; i++) await api().login(WRONG);
      minutes.push((await db.query("SELECT extract(epoch FROM locked_until - updated_at)::integer / 60 AS minutes FROM identity.authentication_lockouts"))[0]?.["minutes"]);
      await endLock();
    }
    expect(minutes).toEqual([1, 2, 4, 8, 15, 15]);
  });

  it("counts a failure for 15 minutes", async () => {
    await times(4, () => api().login(WRONG));
    await db.query("UPDATE identity.authentication_lockouts SET recent_failures = ARRAY(SELECT clock_timestamp() - interval '14 minutes 58 seconds' FROM unnest(recent_failures))");
    await api().login(WRONG);
    expect(await counters()).toMatchObject([{ lock_level: 1, locked: true }]);
    await db.query("UPDATE identity.authentication_lockouts SET lock_level = 0, locked_until = NULL, recent_failures = ARRAY(SELECT clock_timestamp() - interval '15 minutes' FROM generate_series(1, 4))");
    await api().login(WRONG);
    expect(await counters()).toMatchObject([{ failures: 1, lock_level: 0 }]);
  });
});

describe("another account", () => {
  const perAccount = () => db.query("SELECT normalized_email AS email, cardinality(recent_failures) AS failures, lock_level FROM identity.authentication_lockouts JOIN identity.account_email_claims USING (account_id) ORDER BY 1");
  beforeEach(addOther);

  it("is not touched by a lock, whether or not it has a counter itself", async () => {
    for (let i = 0; i < 5; i++) await api().login(WRONG);
    expect(await api().login()).toEqual(FAILED);
    expect((await api().login(PASSWORD, undefined, OTHER)).ok).toBe(true);
    expect(await perAccount()).toEqual([{ email: "OWNER@EXAMPLE.TEST", failures: 0, lock_level: 1 }]);
    await api().login(WRONG, undefined, OTHER);
    expect(await perAccount()).toEqual([{ email: "OTHER@EXAMPLE.TEST", failures: 1, lock_level: 0 }, { email: "OWNER@EXAMPLE.TEST", failures: 0, lock_level: 1 }]);
    await endLock();
    await api().login(WRONG);
    expect((await api().login(PASSWORD, undefined, OTHER)).ok).toBe(true);
    expect(await perAccount()).toEqual([{ email: "OTHER@EXAMPLE.TEST", failures: 0, lock_level: 0 }, { email: "OWNER@EXAMPLE.TEST", failures: 1, lock_level: 1 }]);
  });

  it("keeps its hash when one is renewed, even if the two are equal", async () => {
    await db.query("UPDATE identity.password_credentials SET password_hash = password_hash || '#old'");
    await signIn();
    expect(await db.query("SELECT normalized_email AS email, password_hash LIKE '%#old' AS old FROM identity.password_credentials JOIN identity.account_email_claims USING (account_id) ORDER BY 1"))
      .toEqual([{ email: "OTHER@EXAMPLE.TEST", old: true }, { email: "OWNER@EXAMPLE.TEST", old: false }]);
  });
});

it("uses the settings of the Host for the limit, the session and the device", async () => {
  const strict = await createApi(db.replica(), { ...linkMode, sessions: { idleTimeoutSeconds: 600, absoluteLifetimeSeconds: 7200, familiarDeviceSeconds: 86_400 }, limits: { loginsPerIpPerMinute: 2 } });
  sessionOf(await strict.login());
  expect(await db.query(`SELECT idle_timeout_seconds AS setting, extract(epoch FROM s.idle_expires_at - s.created_at)::integer AS idle, extract(epoch FROM s.absolute_expires_at - s.created_at)::integer AS absolute,
    extract(epoch FROM d.expires_at - d.created_at)::integer AS device FROM identity.sessions s JOIN identity.familiar_devices d USING (account_id)`)).toEqual([{ setting: 600, idle: 600, absolute: 7200, device: 86_400 }]);
  await strict.login();
  expect(await strict.login()).toMatchObject({ ok: false, error: { code: "RATE_LIMIT_EXCEEDED" } });
});

describe("familiar devices", () => {
  const deviceOf = async () => (await db.query<{ device_id: string }>("SELECT device_id FROM identity.familiar_devices ORDER BY created_at DESC, expires_at DESC LIMIT 1"))[0]?.device_id ?? "";

  it("signs in while a stranger keeps the account locked from two replicas", async () => {
    const { deviceToken } = await signIn();
    const results = await times(26, async (i) => (i % 5 === 0 ? api(i).login(PASSWORD, deviceToken) : api(i).login(WRONG)));
    expect(results.filter((result) => result.ok)).toHaveLength(6);
    expect(await counters()).toEqual([{ device_id: null, failures: 0, lock_level: 1, locked: true }]);
    expect(await api().login()).toEqual(FAILED);
  });

  it("locks a device on its own, and deleting it removes its counter", async () => {
    const { deviceToken } = await signIn();
    await times(5, () => api().login(WRONG, deviceToken));
    expect(await api().login(PASSWORD, deviceToken)).toEqual(FAILED);
    expect(await counters()).toEqual([{ device_id: await deviceOf(), failures: 0, lock_level: 1, locked: true }]);
    await signIn();
    await db.query("DELETE FROM identity.familiar_devices");
    expect(await counters()).toEqual([]);
  });

  it("does not accept the secret of another account", async () => {
    await addOther();
    const { deviceToken } = sessionOf(await api().login(PASSWORD, undefined, OTHER));
    await api().login(WRONG, deviceToken);
    expect(await counters()).toMatchObject([{ device_id: null, failures: 1 }]);
  });

  it("does not accept a device after the security version was raised, not even for a lock of its own", async () => {
    const { deviceToken } = await signIn();
    await db.query("UPDATE identity.accounts SET security_version = security_version + 1");
    await api().login(WRONG, deviceToken);
    expect(await counters()).toMatchObject([{ device_id: null, failures: 1 }]);
    expect((await signIn(deviceToken)).deviceToken).not.toBe(deviceToken);
  });

  it("replaces the secret after 180 days: the new one is familiar, the old one is not", async () => {
    const { deviceToken: old } = await signIn();
    await db.query("UPDATE identity.familiar_devices SET created_at = created_at - interval '181 days', expires_at = expires_at - interval '30 days'");
    const { deviceToken: renewed } = await signIn(old);
    expect(renewed).not.toBe(old);
    expect(await db.query("SELECT created_at > now() - interval '1 minute' AS fresh, extract(epoch FROM expires_at - created_at)::integer AS age FROM identity.familiar_devices")).toEqual([{ fresh: true, age: 90 * 86_400 }]);
    expect((await signIn(renewed)).deviceToken).toBe(renewed);
    expect(await count("SELECT 1 FROM identity.familiar_devices")).toBe(1);
    await api().login(WRONG, old);
    expect(await counters()).toMatchObject([{ device_id: null, failures: 1 }]);
  });

  it("keeps the devices of other accounts when one account has too many", async () => {
    await addOther();
    const { deviceToken } = sessionOf(await api().login(PASSWORD, undefined, OTHER));
    await times(21, (i) => api(i).login());
    expect(await count("SELECT 1 FROM identity.familiar_devices")).toBe(21);
    expect(sessionOf(await api().login(PASSWORD, deviceToken, OTHER)).deviceToken).toBe(deviceToken);
  });

  it("removes the one whose last login is the oldest, also when 20 new ones arrive at once (B1)", async () => {
    const daily = await signIn();
    const old = await signIn();
    await db.query("UPDATE identity.familiar_devices SET created_at = created_at - interval '60 days', last_used_at = last_used_at - interval '60 days', expires_at = expires_at - interval '60 days'");
    await signIn(daily.deviceToken);
    await times(19, (i) => api(i).login());
    expect(await count("SELECT 1 FROM identity.familiar_devices")).toBe(20);
    expect((await signIn(daily.deviceToken)).deviceToken).toBe(daily.deviceToken);
    expect((await signIn(old.deviceToken)).deviceToken).not.toBe(old.deviceToken);
  });

  it("still knows the last used ones after the Host shortened the lifetime", async () => {
    await times(20, (i) => api(i).login());
    const strict = await createApi(db.replica(), { ...linkMode, sessions: { familiarDeviceSeconds: 86_400 } });
    const { deviceToken } = sessionOf(await strict.login());
    await strict.login();
    expect(await count("SELECT 1 FROM identity.familiar_devices")).toBe(20);
    expect(sessionOf(await strict.login(PASSWORD, deviceToken)).deviceToken).toBe(deviceToken);
  });

  it("compares the expiry with the right time, whatever the time zone of the database is", async () => {
    await db.query(`ALTER DATABASE ${db.name} SET timezone = 'Pacific/Kiritimati'`);
    try {
      const far = await createApi(db.replica());
      const { deviceToken } = sessionOf(await far.login());
      await db.query("UPDATE identity.familiar_devices SET expires_at = clock_timestamp() + interval '1 minute'");
      expect(sessionOf(await far.login(PASSWORD, deviceToken)).deviceToken).toBe(deviceToken);
      await db.query("UPDATE identity.familiar_devices SET expires_at = clock_timestamp()");
      expect(sessionOf(await far.login(PASSWORD, deviceToken)).deviceToken).not.toBe(deviceToken);
      expect(await db.query("SELECT 1 FROM identity.sessions WHERE abs(extract(epoch FROM created_at - clock_timestamp())) > 60")).toEqual([]);
    } finally {
      await db.query(`ALTER DATABASE ${db.name} RESET timezone`);
    }
  });

  it("survives the cleanup of its device during the login", async () => {
    const { deviceToken } = await signIn();
    const cleanup = await db.session();
    await cleanup.query("DELETE FROM identity.familiar_devices");
    const wrong = api().login(WRONG, deviceToken);
    await db.waiting(1);
    await cleanup.query("COMMIT");
    expect(await wrong).toEqual(FAILED);
    expect(await counters()).toMatchObject([{ device_id: null, failures: 1 }]);
  });
});

describe("after a deadlock", () => {
  it.each([["a failure counts once", WRONG, 0, 1], ["a login creates one session", PASSWORD, 1, 0]])("%s", async (_name, password, sessions, failures) => {
    const { deviceToken } = await signIn();
    await db.query("TRUNCATE identity.sessions CASCADE");
    const other = await db.session();
    // A short wait on the other side would make PostgreSQL end that one instead.
    await other.query("SET LOCAL deadlock_timeout = '10s'");
    await other.query("SELECT 1 FROM identity.familiar_devices FOR UPDATE");
    const login = api().login(password, deviceToken);
    await db.waiting(1);
    const ended = Number((await db.query("SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()"))[0]?.["deadlocks"]);
    await other.query("SELECT 1 FROM identity.accounts FOR UPDATE");
    await other.query("COMMIT");
    expect((await login).ok).toBe(sessions === 1);
    await expect.poll(async () => Number((await db.query("SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()"))[0]?.["deadlocks"])).toBe(ended + 1);
    expect(await count("SELECT 1 FROM identity.sessions")).toBe(sessions);
    expect((await counters()).reduce((sum, counter) => sum + counter.failures, 0)).toBe(failures);
  });
});

describe("administrators (C6)", () => {
  const role = async (permission: string, roleStatus = "ACTIVE", permissionStatus = "ACTIVE") => {
    const [roleId, permissionId] = [randomUUID(), randomUUID()];
    await db.query("INSERT INTO identity.roles (role_id, code, status, name, created_at, updated_at) VALUES ($1, 'SOME_ROLE', $2, 'Some role', now(), now())", [roleId, roleStatus]);
    await db.query("INSERT INTO identity.permissions (permission_id, code, status, created_at, updated_at) VALUES ($1, $2, $3, now(), now())", [permissionId, permission, permissionStatus]);
    await db.query("INSERT INTO identity.role_permissions VALUES ($1, $2, now())", [roleId, permissionId]);
    return roleId;
  };
  const assign = "INSERT INTO identity.account_roles (account_id, role_id, assigned_at) SELECT account_id, role_id, now() FROM identity.accounts, identity.roles";

  it("gets no session, also when the role arrives during the login", async () => {
    await role("identity.accounts.suspend");
    expect(await whileLocked(() => api().login(), assign)).toEqual(FAILED);
    expect([await count("SELECT 1 FROM identity.sessions"), await events(), api().observed]).toEqual([0, {}, ["MFA_UNAVAILABLE"]]);
  });
  it("does not stop anybody else", async () => {
    await role("identity.accounts.suspend");
    await db.query(assign);
    await addOther();
    expect(await api().login()).toEqual(FAILED);
    expect((await api().login(PASSWORD, undefined, OTHER)).ok).toBe(true);
  });
  it.each<[string, Parameters<typeof role>]>([["a permission of the product", ["goals.goal.edit"]], ["a retired role", ["identity.accounts.suspend", "RETIRED"]], ["a retired permission", ["identity.accounts.suspend", "ACTIVE", "RETIRED"]]])("%s does not make one", async (_name, values) => {
    await role(...values);
    await db.query(assign);
    await signIn();
  });
});

describe("outdated hash", () => {
  const stored = async () => (await db.query("SELECT password_hash LIKE '%#old' AS old, revision FROM identity.password_credentials"))[0];
  beforeEach(() => db.query("UPDATE identity.password_credentials SET password_hash = password_hash || '#old'"));

  it("is replaced without a new revision, also by many logins at once", async () => {
    expect((await times(6, (i) => api(i).login())).every((result) => result.ok)).toBe(true);
    expect(await stored()).toEqual({ old: false, revision: 1 });
  });
  it("does not undo a new password that commits first", async () => {
    let calls = 0;
    api().hashing = async () => { if (++calls === 2) await db.query(`UPDATE identity.password_credentials SET password_hash = '${HASH}$new', revision = 2`); };
    await signIn();
    expect(await db.query("SELECT password_hash, revision FROM identity.password_credentials")).toEqual([{ password_hash: `${HASH}$new`, revision: 2 }]);
  });
  it("needs no account lock, so that the answer does not wait for one", async () => {
    let calls = 0;
    api().hashing = async () => { if (++calls === 2) await (await db.session()).query("SELECT 1 FROM identity.accounts FOR UPDATE"); };
    await signIn();
    expect(await stored()).toMatchObject({ old: false });
  });
});

it("takes the client address from the context, which must be there", async () => {
  await expect(api().identity.authentication.login({ email: "a@example.test", password: PASSWORD }, { ...CONTEXT, ipAddress: undefined as never })).rejects.toBeInstanceOf(Error);
});
