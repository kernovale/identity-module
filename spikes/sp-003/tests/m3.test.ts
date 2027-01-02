// M3 candidates on the candidate schema, with the rights of A9. Overlap is observed in pg_stat_activity, never assumed.
import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import { promisify } from "node:util";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import * as m3 from "../src/m3.ts";
import { createM3Database, type M3Database } from "../support/m3-db.ts";

let db: M3Database; let admin: pg.Pool; let a: pg.Pool; let b: pg.Pool; let maintenance: pg.Pool;
beforeAll(async () => {
  db = await createM3Database();
  ({ admin, maintenance } = db);
  [a, b] = [db.runtime(), db.runtime()]; // two pools stand for two API replicas
});
afterAll(() => db.close());

const HASH = "$argon2id$old";
async function account(status = "ACTIVE"): Promise<string> {
  const id = randomUUID();
  await admin.query("INSERT INTO identity.accounts (account_id, status, created_at, updated_at, activated_at) VALUES ($1, $2, now(), now(), CASE WHEN $2 <> 'PENDING_VERIFICATION' THEN now() END)", [id, status]);
  await admin.query("INSERT INTO identity.password_credentials (account_id, password_hash, updated_at) VALUES ($1, $2, now())", [id, HASH]);
  return id;
}
const attempt = async (deps: m3.Deps, id: string, right: boolean, device?: string) => m3.decideLogin(deps, await m3.readEvidence(deps.pool, id, right, device));
async function login(id: string, deps: m3.Deps = { pool: a }, device?: string) {
  const result = await attempt(deps, id, true, device);
  if (result.kind !== "AUTHENTICATED") throw new Error(`login refused: ${result.reason}`);
  return result;
}
const reason = (result: m3.LoginOutcome) => (result.kind === "REFUSED" ? result.reason : result.kind);
const count = async (sql: string, ...values: unknown[]) => Number((await admin.query(`SELECT count(*) AS n FROM identity.${sql}`, values)).rows[0].n);
const session = async (id: string) => (await admin.query("SELECT * FROM identity.sessions WHERE session_id = $1", [id])).rows[0];
const times = <T,>(n: number, run: (i: number) => Promise<T>) => Promise.all(Array.from({ length: n }, (_, i) => run(i)));
const pool = (i: number) => (i % 2 === 0 ? a : b);
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

async function waiters(n: number): Promise<void> {
  for (let i = 0; i < 1000; i++) {
    if ((await admin.query("SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'")).rowCount === n) return;
    await sleep(5);
  }
  throw new Error(`never saw ${n} waiting connections`);
}
/** Holds a row while `start` queues its work one after another, then releases it. PostgreSQL serves the queue in order. */
async function queued<T extends readonly (() => Promise<unknown>)[]>(sql: string, id: string, work: T, whileHeld?: (holder: pg.PoolClient) => Promise<unknown>): Promise<{ [K in keyof T]: Awaited<ReturnType<T[K]>> }> {
  const holder = await admin.connect();
  try {
    await holder.query("BEGIN");
    await holder.query(sql, [id]);
    const running: Promise<unknown>[] = [];
    for (const [i, start] of work.entries()) { const run = start(); run.catch(() => undefined); running.push(run); await waiters(i + 1); }
    await whileHeld?.(holder);
    await holder.query("COMMIT");
    return await Promise.all(running) as never;
  } finally { await holder.query("ROLLBACK"); holder.release(); }
}
const ACCOUNT = "SELECT 1 FROM identity.accounts WHERE account_id = $1 FOR UPDATE";
const SESSION = "SELECT 1 FROM identity.sessions WHERE session_id = $1 FOR UPDATE";

describe("candidate schema", () => {
  it("passes the constraint checks of Checkpoint A", async () => {
    const { stdout } = await promisify(execFile)(process.execPath, [new URL("../scripts/check-m3-candidate.ts", import.meta.url).pathname], { env: process.env });
    expect(stdout.match(/^ok /gm)).toHaveLength(14);
  });
  it.each<[string, () => pg.Pool, string]>([
    ["runtime deletes sessions", () => a, "DELETE FROM identity.sessions"], ["runtime deletes tokens", () => a, "DELETE FROM identity.refresh_tokens"],
    ["runtime deletes counters", () => a, "DELETE FROM identity.authentication_lockouts"], ["runtime deletes counts", () => a, "DELETE FROM identity.rejection_counts"],
    ["maintenance reads token digests", () => maintenance, "SELECT token_digest FROM identity.refresh_tokens"], ["maintenance reads device digests", () => maintenance, "SELECT token_digest FROM identity.familiar_devices"],
    ["maintenance reads whose session it is", () => maintenance, "SELECT account_id FROM identity.sessions"], ["maintenance changes sessions", () => maintenance, "UPDATE identity.sessions SET revoked_at = NULL"],
    ["maintenance reads counters", () => maintenance, "SELECT 1 FROM identity.authentication_lockouts"],
  ])("refused: %s", async (_name, who, sql) => { await expect(who().query(sql)).rejects.toMatchObject({ code: "42501" }); });
});

describe("rights and isolation", () => {
  it("the runtime role has exactly the rights of A9 on the new tables", async () => {
    const { rows } = await admin.query(`SELECT table_name AS name, string_agg(privilege_type, ' ' ORDER BY privilege_type) AS rights FROM information_schema.role_table_grants
      WHERE table_schema = 'identity' AND grantee LIKE '%_runtime' AND table_name = ANY($1) GROUP BY 1 ORDER BY 1`, [["sessions", "refresh_tokens", "familiar_devices", "authentication_lockouts", "rejection_counts"]]);
    expect(Object.fromEntries(rows.map((row) => [row.name, row.rights]))).toEqual({
      sessions: "INSERT SELECT UPDATE", refresh_tokens: "INSERT SELECT UPDATE", authentication_lockouts: "INSERT SELECT UPDATE", rejection_counts: "INSERT SELECT UPDATE", familiar_devices: "DELETE INSERT SELECT UPDATE",
    });
  });
  it("the maintenance role reads exactly the columns it needs to find old rows", async () => {
    const { rows } = await admin.query(`SELECT table_name AS name, string_agg(column_name, ' ' ORDER BY column_name) AS columns FROM information_schema.column_privileges
      WHERE table_schema = 'identity' AND grantee LIKE '%_maintenance' AND privilege_type = 'SELECT' AND table_name = ANY($1) GROUP BY 1`, [["sessions", "refresh_tokens", "familiar_devices", "authentication_lockouts", "rejection_counts"]]);
    expect(Object.fromEntries(rows.map((row) => [row.name, row.columns]))).toEqual({ sessions: "idle_expires_at session_id", familiar_devices: "device_id expires_at", rejection_counts: "event_type minute scope" });
  });
  it.each(["sessions", "refresh_tokens", "familiar_devices", "authentication_lockouts", "rejection_counts"])("a product role, which has no rights in the schema, gets nothing from %s", async (table) => {
    const role = `m3_product_${randomUUID().slice(0, 8)}`;
    const client = await admin.connect();
    try {
      await client.query("BEGIN"); // the role disappears with the rollback
      await client.query(`CREATE ROLE ${role}`);
      // Even if the Host lets it into the schema, the tables stay closed.
      await client.query(`GRANT USAGE ON SCHEMA identity TO ${role}`);
      await client.query(`SET LOCAL ROLE ${role}`);
      for (const sql of [`SELECT 1 FROM identity.${table}`, `DELETE FROM identity.${table}`]) {
        await client.query("SAVEPOINT s");
        await expect(client.query(sql)).rejects.toMatchObject({ code: "42501" });
        await client.query("ROLLBACK TO s");
      }
    } finally { await client.query("ROLLBACK"); client.release(); }
  });
  it("every write keeps its rule when the database defaults to repeatable read", async () => {
    const strict = db.runtime({ options: "-c default_transaction_isolation=repeatable\\ read" });
    expect((await strict.query("SHOW default_transaction_isolation")).rows).toEqual([{ default_transaction_isolation: "repeatable read" }]);
    const deps = { pool: strict };
    const id = await account();
    const mine = await login(id, deps);
    expect((await queued(ACCOUNT, id, Array.from({ length: 5 }, () => () => m3.refresh(deps, mine.refreshToken)))).map((r) => r.kind)).toEqual(["ROTATED", "REUSE", "INVALID", "INVALID", "INVALID"]);
    const evidence = await m3.readEvidence(strict, id, false);
    expect((await queued(ACCOUNT, id, Array.from({ length: 7 }, () => () => m3.decideLogin(deps, evidence)))).map(reason)).toEqual([...Array(4).fill("COUNTED"), "LOCKS", "LOCKED", "LOCKED"]);
    const other = await account();
    const s = await login(other, deps);
    await admin.query("UPDATE identity.sessions SET created_at = now() - interval '5 minutes', last_activity_at = now() - interval '5 minutes' WHERE session_id = $1", [s.sessionId]);
    expect(await queued(SESSION, s.sessionId, [1, 2].map(() => () => m3.recordActivity(deps, other, s.sessionId)))).toEqual(["EXTENDED", "RECENT"]);
    const [replaced] = await queued("SELECT 1 FROM identity.password_credentials WHERE account_id = $1 FOR UPDATE", other, [() => m3.rehash(strict, other, HASH, "$argon2id$re")] as const,
      (holder) => holder.query("UPDATE identity.password_credentials SET password_hash = '$argon2id$new' WHERE account_id = $1", [other]));
    expect(replaced).toBe(false);
    const processes = Array.from({ length: 4 }, () => new m3.RejectionCounts(strict, () => 0));
    for (let round = 0; round < 25; round++) { for (const p of processes) p.add("ISOLATION", "X"); await Promise.all(processes.map((p) => p.flush(true))); }
    expect((await admin.query("SELECT count::int AS n FROM identity.rejection_counts WHERE event_type = 'ISOLATION'")).rows).toEqual([{ n: 100 }]);
    await admin.query("DELETE FROM identity.rejection_counts");
    await strict.end();
  });
});

describe("password failures (A3)", () => {
  const T0 = new Date("2027-01-01T00:00:00Z");
  const at = (ms: number) => ({ pool: a, clock: () => new Date(+T0 + ms) });
  const fail = async (id: string, n: number, ms: number, device?: string) => { const all = []; for (let i = 0; i < n; i++) all.push(reason(await attempt(at(ms), id, false, device))); return all; };

  it("20 at once: five count, one of them locks, the rest and a right password among them are refused", async () => {
    const id = await account();
    const evidence = await m3.readEvidence(a, id, false);
    const results = await queued(ACCOUNT, id, Array.from({ length: 20 }, (_, i) => () => m3.decideLogin({ pool: pool(i) }, { ...evidence, passwordIsRight: i === 12 })));
    expect(results.map(reason)).toEqual([...Array(4).fill("COUNTED"), "LOCKS", ...Array(15).fill("LOCKED")]);
    expect(await count("sessions WHERE account_id = $1", id)).toBe(0);
    expect(await count("security_events WHERE subject_account_id = $1", id)).toBe(6); // five attempts, one lock: bounded
  });
  it.each([[899_999, "LOCKS"], [900_000, "COUNTED"]] as const)("the fifth failure %d ms after the first: %s", async (ms, expected) => {
    const id = await account();
    await fail(id, 1, 0); await fail(id, 3, 1000);
    expect(await fail(id, 1, ms)).toEqual([expected]);
  });
  it("slides: five failures across the edge of any fixed window lock", async () => {
    const id = await account();
    await fail(id, 1, 0); await fail(id, 3, 890_000);
    expect(await fail(id, 1, 901_000)).toEqual(["COUNTED"]); // the first one is out
    expect(await fail(id, 1, 902_000)).toEqual(["LOCKS"]);
  });
  it("locks for 1, 2, 4, 8, 15, 15 minutes, is free exactly at the end, and then needs five new failures", async () => {
    const id = await account();
    let now = 0;
    for (const minutes of [1, 2, 4, 8, 15, 15]) {
      expect(await fail(id, 5, now)).toEqual([...Array(4).fill("COUNTED"), "LOCKS"]);
      now += minutes * 60_000;
      expect(await fail(id, 3, now - 1)).toEqual(Array(3).fill("LOCKED"));
      const { rows } = await admin.query("SELECT locked_until FROM identity.authentication_lockouts WHERE account_id = $1", [id]);
      expect(rows[0].locked_until).toEqual(new Date(+T0 + now)); // not extended
    }
    expect(await fail(id, 1, now)).toEqual(["COUNTED"]);
  });
  it("a completed login clears the level; time alone does not", async () => {
    const id = await account();
    await fail(id, 5, 0);
    const day = 86_400_000;
    expect(await attempt(at(day), id, false).then(reason)).toBe("COUNTED");
    await fail(id, 4, day);
    expect((await admin.query("SELECT lock_level FROM identity.authentication_lockouts WHERE account_id = $1", [id])).rows[0].lock_level).toBe(2);
    await login(id, at(2 * day));
    await fail(id, 4, 2 * day);
    expect(await attempt(at(2 * day), id, false)).toMatchObject({ until: new Date(+T0 + 2 * day + 60_000) });
  });
  it.each(["PENDING_VERIFICATION", "SUSPENDED"])("%s accounts count nothing and never log in", async (status) => {
    const id = await account(status);
    for (const right of [true, false]) expect(reason(await attempt({ pool: a }, id, right))).toBe("STALE");
    expect(await count("authentication_lockouts WHERE account_id = $1", id)).toBe(0);
  });
  it("an administrator gets no session, also when the role arrives while the login waits", async () => {
    const id = await account();
    const [role, permission] = [randomUUID(), randomUUID()];
    await admin.query("INSERT INTO identity.roles (role_id, code, status, name, created_at, updated_at) VALUES ($1, 'SUPPORT', 'ACTIVE', 'S', now(), now())", [role]);
    await admin.query("INSERT INTO identity.permissions VALUES ($1, 'identity.account.read', 'ACTIVE', NULL, now(), now())", [permission]);
    await admin.query("INSERT INTO identity.role_permissions VALUES ($1, $2, now())", [role, permission]);
    for (let i = 0; i < 2; i++) await attempt({ pool: a }, id, false);
    const [result] = await queued(ACCOUNT, id, [() => attempt({ pool: a }, id, true)] as const, (holder) => holder.query("INSERT INTO identity.account_roles VALUES ($1, $2, now())", [id, role]));
    expect(reason(result)).toBe("MFA_UNAVAILABLE");
    // A right password alone clears nothing.
    expect((await admin.query("SELECT cardinality(recent_failures) AS n FROM identity.authentication_lockouts WHERE account_id = $1", [id])).rows).toEqual([{ n: 2 }]);
    expect(await count("sessions WHERE account_id = $1", id)).toBe(0);
  });

  describe("a hash that finishes after a password change", () => {
    const change = (id: string) => m3.raiseVersion({ pool: b }, id, "SECURITY_CHANGE", (tx) => tx.query("UPDATE identity.password_credentials SET password_hash = '$argon2id$new', revision = revision + 1 WHERE account_id = $1", [id]));
    it.each([true, false])("right password: %s, change first: nothing counted, no session", async (right) => {
      const id = await account();
      const evidence = await m3.readEvidence(a, id, right);
      const [, result] = await queued(ACCOUNT, id, [() => change(id), () => m3.decideLogin({ pool: a }, evidence)] as const);
      expect(reason(result)).toBe("STALE");
      expect(await count("sessions WHERE account_id = $1", id) + await count("authentication_lockouts WHERE account_id = $1", id)).toBe(0);
    });
    it("login first: its session is revoked by the change", async () => {
      const id = await account();
      const evidence = await m3.readEvidence(a, id, true);
      const [result] = await queued(ACCOUNT, id, [() => m3.decideLogin({ pool: a }, evidence), () => change(id)] as const);
      if (result.kind !== "AUTHENTICATED") throw new Error("expected a session");
      expect(await session(result.sessionId)).toMatchObject({ revoked_reason: "SECURITY_CHANGE" });
      expect((await m3.refresh({ pool: b }, result.refreshToken)).kind).toBe("INVALID");
    });
    it("only the revision changed: still refused", async () => {
      const id = await account();
      const evidence = await m3.readEvidence(a, id, true);
      await admin.query("UPDATE identity.password_credentials SET revision = revision + 1 WHERE account_id = $1", [id]);
      expect(reason(await m3.decideLogin({ pool: a }, evidence))).toBe("STALE");
    });
  });
  it("only the security version changed: also refused", async () => {
    const id = await account();
    const evidence = await m3.readEvidence(a, id, true);
    await m3.raiseVersion({ pool: b }, id, "LOGOUT_ALL");
    expect(reason(await m3.decideLogin({ pool: a }, evidence))).toBe("STALE");
  });
  it("judges the lock by the clock after the wait, not before", async () => {
    const id = await account();
    for (let i = 0; i < 5; i++) await attempt({ pool: a }, id, false);
    await admin.query("UPDATE identity.authentication_lockouts SET locked_until = clock_timestamp() + interval '400 milliseconds' WHERE account_id = $1", [id]);
    const [result] = await queued(ACCOUNT, id, [() => attempt({ pool: a }, id, true)] as const, () => sleep(600));
    expect(reason(result)).toBe("AUTHENTICATED");
  });
  it("rehash: two logins replace it once, and never a newer password", async () => {
    const id = await account();
    const results = await times(2, (i) => m3.rehash(pool(i), id, HASH, `$argon2id$re${i}`));
    expect(results.filter(Boolean)).toHaveLength(1);
    expect((await admin.query("SELECT revision FROM identity.password_credentials WHERE account_id = $1", [id])).rows[0].revision).toBe(1);
    const other = await account();
    const [replaced] = await queued("SELECT 1 FROM identity.password_credentials WHERE account_id = $1 FOR UPDATE", other, [() => m3.rehash(a, other, HASH, "$argon2id$re")] as const,
      (holder) => holder.query("UPDATE identity.password_credentials SET password_hash = '$argon2id$new' WHERE account_id = $1", [other]));
    expect(replaced).toBe(false);
  });
  it("a signing failure commits nothing and keeps the counter", async () => {
    const id = await account();
    await fail(id, 2, 0);
    await expect(attempt({ ...at(1), sign: () => { throw new Error("key"); } }, id, true)).rejects.toThrow("key");
    expect(await count("sessions WHERE account_id = $1", id) + await count("familiar_devices WHERE account_id = $1", id)).toBe(0);
    expect((await admin.query("SELECT cardinality(recent_failures) AS n FROM identity.authentication_lockouts WHERE account_id = $1", [id])).rows[0].n).toBe(2);
  });
});

describe("familiar devices (A1)", () => {
  const five = async (id: string, device?: string) => { for (let i = 0; i < 5; i++) await attempt({ pool: pool(i) }, id, false, device); };
  it("failures elsewhere do not lock it, its failures lock nobody else", async () => {
    const id = await account();
    const { deviceSecret } = await login(id);
    await five(id);
    expect(reason(await attempt({ pool: a }, id, true))).toBe("LOCKED");
    expect(reason(await attempt({ pool: b }, id, true, deviceSecret))).toBe("AUTHENTICATED");
    expect(reason(await attempt({ pool: a }, id, true))).toBe("LOCKED"); // the login cleared only its own counter
    const other = await account();
    const second = await login(other);
    await five(other, second.deviceSecret);
    expect(reason(await attempt({ pool: a }, other, true, second.deviceSecret))).toBe("LOCKED");
    expect(reason(await attempt({ pool: a }, other, true))).toBe("AUTHENTICATED");
  });
  it.each(["another account", "an old version", "after expiry", "a made-up secret"])("unknown without a sign: %s", async (what) => {
    const id = await account();
    let { deviceSecret } = await login(what === "another account" ? await account() : id);
    if (what === "an old version") await m3.raiseVersion({ pool: a }, id, "SECURITY_CHANGE");
    if (what === "after expiry") await admin.query("UPDATE identity.familiar_devices SET created_at = now() - interval '91 days', expires_at = now() - interval '1 second' WHERE account_id = $1", [id]);
    if (what === "a made-up secret") deviceSecret = "x".repeat(43);
    await five(id, deviceSecret);
    expect(await count("authentication_lockouts WHERE account_id = $1 AND device_id IS NULL AND lock_level = 1", id)).toBe(1);
  });
  it("keeps its secret until 180 days, then gets a new one, and the old one is unknown", async () => {
    const id = await account();
    const first = await login(id);
    const again = await login(id, { pool: a }, first.deviceSecret);
    expect(again.deviceSecret).toBe(first.deviceSecret);
    await admin.query("UPDATE identity.familiar_devices SET created_at = now() - interval '181 days' WHERE account_id = $1", [id]);
    const renewed = await login(id, { pool: a }, first.deviceSecret);
    expect(renewed.deviceSecret).not.toBe(first.deviceSecret);
    expect(await count("familiar_devices WHERE account_id = $1", id)).toBe(1);
    await attempt({ pool: a }, id, false, first.deviceSecret);
    expect(await count("authentication_lockouts WHERE account_id = $1 AND device_id IS NULL", id)).toBe(1);
  });
  it("25 new devices at once leave 20, and a device in use stays", async () => {
    const id = await account();
    const old = await login(id);
    await times(25, async (i) => attempt({ pool: pool(i) }, id, true));
    expect(await count("familiar_devices WHERE account_id = $1", id)).toBe(20);
    const used = await login(id);
    for (let i = 0; i < 25; i++) { await login(id); await login(id, { pool: a }, used.deviceSecret); }
    expect(await count("familiar_devices WHERE token_digest = $1", m3.digest(used.deviceSecret))).toBe(1);
    expect(await count("familiar_devices WHERE token_digest = $1", m3.digest(old.deviceSecret))).toBe(0);
  });
});

describe("refresh (A4)", () => {
  it("10 at once across two replicas: one rotation, then reuse ends this session only", async () => {
    for (let round = 0; round < 10; round++) {
      const id = await account();
      const [mine, other] = [await login(id), await login(id)];
      const results = await queued(ACCOUNT, id, Array.from({ length: 10 }, (_, i) => () => m3.refresh({ pool: pool(i) }, mine.refreshToken)));
      expect(results.map((r) => r.kind)).toEqual(["ROTATED", "REUSE", ...Array(8).fill("INVALID")]);
      expect(await session(mine.sessionId)).toMatchObject({ revoked_reason: "REFRESH_REUSE" });
      expect(await count("security_events WHERE session_id = $1 AND event_type = 'SESSION_REVOKED'", mine.sessionId)).toBe(1);
      expect(await count("security_events WHERE session_id = $1 AND event_type = 'REFRESH_TOKEN_REUSE_DETECTED'", mine.sessionId)).toBe(1);
      expect((await m3.refresh({ pool: a }, other.refreshToken)).kind).toBe("ROTATED");
    }
  });
  it("20 used tokens at once: one event, one notice, also after the limits are used up", async () => {
    const id = await account();
    const mine = await login(id);
    let token = mine.refreshToken;
    const kinds: string[] = [];
    for (let i = 0; i < 11; i++) { const r = await m3.refresh({ pool: a }, token); kinds.push(r.kind); if (r.kind === "ROTATED") token = r.refreshToken; }
    expect(kinds).toEqual([...Array(10).fill("ROTATED"), "LIMITED"]);
    const before = await count("outbox_messages WHERE type = 'REFRESH_TOKEN_REUSE_NOTICE'");
    const results = await queued(ACCOUNT, id, Array.from({ length: 20 }, (_, i) => () => m3.refresh({ pool: pool(i) }, mine.refreshToken)));
    expect(results.map((r) => r.kind)).toEqual(["REUSE", ...Array(19).fill("INVALID")]);
    expect(await count("outbox_messages WHERE type = 'REFRESH_TOKEN_REUSE_NOTICE'")).toBe(before + 1);
    expect(await count("security_events WHERE session_id = $1 AND event_type = 'REFRESH_TOKEN_REUSE_DETECTED'", mine.sessionId)).toBe(1);
  });
  it("unknown tokens and ended sessions are limited per address and wait for no lock", async () => {
    const id = await account();
    const mine = await login(id);
    await m3.endSession({ pool: a }, { refreshToken: mine.refreshToken }, "LOGOUT");
    const ip = randomUUID();
    const holder = await admin.connect();
    await holder.query("BEGIN"); await holder.query(ACCOUNT, [id]);
    try {
      expect((await m3.refresh({ pool: a }, mine.refreshToken, ip)).kind).toBe("INVALID");
      expect(await m3.endSession({ pool: a }, { refreshToken: mine.refreshToken }, "LOGOUT")).toBe("NOTHING");
      const rest = await times(300, (i) => m3.refresh({ pool: pool(i) }, "unknown", ip));
      expect(rest.filter((r) => r.kind === "INVALID")).toHaveLength(299);
      expect(rest.filter((r) => r.kind === "LIMITED")).toHaveLength(1);
    } finally { await holder.query("ROLLBACK"); holder.release(); }
  });
  it("a notice that cannot be encrypted commits nothing, is limited without a lock, and is found again", async () => {
    const id = await account();
    const mine = await login(id);
    await m3.refresh({ pool: a }, mine.refreshToken);
    const broken = { pool: a, seal: () => { throw new Error("no key"); } };
    for (let i = 0; i < 10; i++) await expect(i % 2 ? m3.refresh(broken, mine.refreshToken) : m3.endSession(broken, { refreshToken: mine.refreshToken }, "LOGOUT")).rejects.toThrow(m3.Unavailable);
    expect((await session(mine.sessionId)).revoked_at).toBeNull();
    expect(await count("security_events WHERE session_id = $1 AND event_type = 'REFRESH_TOKEN_REUSE_DETECTED'", mine.sessionId)).toBe(0);
    const holder = await admin.connect();
    await holder.query("BEGIN"); await holder.query(ACCOUNT, [id]);
    try {
      expect((await m3.refresh(broken, mine.refreshToken)).kind).toBe("LIMITED");
      await expect(m3.endSession(broken, { refreshToken: mine.refreshToken }, "LOGOUT")).rejects.toThrow("LIMITED");
    } finally { await holder.query("ROLLBACK"); holder.release(); }
    await admin.query("DELETE FROM identity.rate_limit_buckets"); // the next minute
    expect((await m3.refresh({ pool: a }, mine.refreshToken)).kind).toBe("REUSE");
  });
  it("a signing failure keeps the token usable", async () => {
    const mine = await login(await account());
    await expect(m3.refresh({ pool: a, sign: () => { throw new Error("key"); } }, mine.refreshToken)).rejects.toThrow("key");
    expect((await m3.refresh({ pool: a }, mine.refreshToken)).kind).toBe("ROTATED");
  });
  it("a token used up between lookup and lock is reuse", async () => {
    const mine = await login(await account());
    const result = await m3.refresh({ pool: a, beforeLock: async () => { await m3.refresh({ pool: b }, mine.refreshToken); } }, mine.refreshToken);
    expect(result.kind).toBe("REUSE");
  });
  it("a clock that steps back gives no error and no later deadline", async () => {
    const id = await account();
    const mine = await login(id);
    const { absolute_expires_at, last_activity_at } = await session(mine.sessionId);
    const back = { pool: a, clock: () => new Date(+last_activity_at - 2000) };
    expect((await m3.refresh(back, mine.refreshToken)).kind).toBe("ROTATED");
    expect(await m3.recordActivity(back, id, mine.sessionId)).toBe("RECENT");
    expect(await m3.endSession(back, { accountId: id, sessionId: mine.sessionId }, "LOGOUT")).toBe("ENDED");
    const ended = await session(mine.sessionId);
    expect(ended.absolute_expires_at).toEqual(absolute_expires_at);
    expect(ended.revoked_at).toEqual(last_activity_at); // not before it
  });
  it("a session that expires while the refresh waits is over", async () => {
    const id = await account();
    const mine = await login(id);
    await admin.query("UPDATE identity.sessions SET idle_expires_at = clock_timestamp() + interval '400 milliseconds' WHERE session_id = $1", [mine.sessionId]);
    const [result] = await queued(ACCOUNT, id, [() => m3.refresh({ pool: a }, mine.refreshToken)] as const, () => sleep(600));
    expect(result.kind).toBe("INVALID");
  });
  it("the absolute deadline counts on its own, without help from the constraint", async () => {
    const id = await account();
    const mine = await login(id);
    const { rows } = await admin.query("SELECT pg_get_constraintdef(oid) AS definition FROM pg_constraint WHERE conname = 'sessions_deadline_check'");
    await admin.query("ALTER TABLE identity.sessions DROP CONSTRAINT sessions_deadline_check");
    try {
      await admin.query("UPDATE identity.sessions SET absolute_expires_at = now() - interval '1 second' WHERE session_id = $1", [mine.sessionId]);
      expect(await m3.verifySession({ pool: a }, id, mine.sessionId)).toBe(false);
      expect((await m3.refresh({ pool: a }, mine.refreshToken)).kind).toBe("INVALID");
      expect(await m3.recordActivity({ pool: a }, id, mine.sessionId)).toBe("ENDED");
    } finally {
      await admin.query("DELETE FROM identity.sessions WHERE session_id = $1", [mine.sessionId]);
      await admin.query(`ALTER TABLE identity.sessions ADD CONSTRAINT sessions_deadline_check ${rows[0].definition}`);
    }
  });
  it.each([["idle", 1_800_000], ["absolute", 86_400_000]] as const)("%s deadline: valid one millisecond before, over exactly at it", async (kind, ms) => {
    const id = await account();
    const T0 = new Date("2027-01-01T00:00:00Z");
    const clock = (offset: number) => ({ pool: a, clock: () => new Date(+T0 + offset) });
    const mine = await login(id, clock(0));
    const before = async () => { const { last_activity_at, idle_expires_at, absolute_expires_at } = await session(mine.sessionId); return { last_activity_at, idle_expires_at, absolute_expires_at }; };
    if (kind === "absolute") await admin.query("UPDATE identity.sessions SET idle_expires_at = absolute_expires_at WHERE session_id = $1", [mine.sessionId]);
    const deadlines = await before();
    expect(await m3.verifySession(clock(ms - 1), id, mine.sessionId)).toBe(true);
    expect(await m3.verifySession(clock(ms), id, mine.sessionId)).toBe(false);
    expect((await m3.refresh(clock(ms), mine.refreshToken, randomUUID())).kind).toBe("INVALID");
    expect((await m3.refresh(clock(ms - 1), mine.refreshToken)).kind).toBe("ROTATED");
    expect(await before()).toEqual(deadlines); // a refresh is no activity and extends nothing
  });
});

describe("login, refresh, version change and logout in both orders", () => {
  const live = async (id: string, sid: string) => m3.verifySession({ pool: a }, id, sid);
  it("refresh then version change, and the other way round: no credential survives", async () => {
    for (const refreshFirst of [true, false]) {
      const id = await account();
      const mine = await login(id);
      const work = [() => m3.refresh({ pool: a }, mine.refreshToken), () => m3.raiseVersion({ pool: b }, id, "SECURITY_CHANGE")] as const;
      const results = await queued(ACCOUNT, id, refreshFirst ? work : [work[1], work[0]]);
      const rotated = results.find((r) => r !== undefined) as m3.RefreshOutcome;
      expect(rotated.kind).toBe(refreshFirst ? "ROTATED" : "INVALID");
      if (rotated.kind === "ROTATED") expect((await m3.refresh({ pool: a }, rotated.refreshToken)).kind).toBe("INVALID");
      expect(await live(id, mine.sessionId)).toBe(false);
    }
  });
  it("refresh then logout with the same token is reuse; logout then refresh is invalid", async () => {
    for (const refreshFirst of [true, false]) {
      const id = await account();
      const mine = await login(id);
      const work = [() => m3.refresh({ pool: a }, mine.refreshToken).then((r) => r.kind), () => m3.endSession({ pool: b }, { refreshToken: mine.refreshToken }, "LOGOUT")] as const;
      expect(await queued(ACCOUNT, id, refreshFirst ? work : [work[1], work[0]])).toEqual(refreshFirst ? ["ROTATED", "REUSE"] : ["ENDED", "INVALID"]);
      expect(await live(id, mine.sessionId)).toBe(false);
    }
  });
  it("login and refresh of another session do not disturb each other", async () => {
    for (const loginFirst of [true, false]) {
      const id = await account();
      const mine = await login(id);
      const evidence = await m3.readEvidence(a, id, true);
      const work = [() => m3.decideLogin({ pool: a }, evidence).then((r) => r.kind), () => m3.refresh({ pool: b }, mine.refreshToken).then((r) => r.kind)] as const;
      expect([...await queued(ACCOUNT, id, loginFirst ? work : [work[1], work[0]])].sort()).toEqual(["AUTHENTICATED", "ROTATED"]);
    }
  });
  it("logout twice, and by access token, ends only the own session", async () => {
    const id = await account();
    const [mine, other] = [await login(id), await login(id)];
    const by = { accountId: id, sessionId: mine.sessionId };
    expect((await times(5, (i) => m3.endSession({ pool: pool(i) }, by, "LOGOUT"))).sort()).toEqual(["ENDED", ...Array(4).fill("NOTHING")]);
    expect(await m3.endSession({ pool: a }, { accountId: await account(), sessionId: other.sessionId }, "LOGOUT")).toBe("NOTHING");
    expect(await live(id, other.sessionId)).toBe(true);
  });
  it("a login replaces the session of a current token, and a used one is reuse", async () => {
    const [x, y] = [await login(await account()), await login(await account())];
    expect(await m3.endSession({ pool: a }, { refreshToken: x.refreshToken }, "REPLACED")).toBe("ENDED");
    expect(await session(x.sessionId)).toMatchObject({ revoked_reason: "REPLACED" });
    await m3.refresh({ pool: a }, y.refreshToken);
    expect(await m3.endSession({ pool: a }, { refreshToken: y.refreshToken }, "REPLACED")).toBe("REUSE");
  });
  it("two people who swap browsers do not deadlock", async () => {
    for (let round = 0; round < 10; round++) {
      const [x, y] = [await account(), await account()];
      const [sx, sy] = [await login(x), await login(y)];
      const swap = async (own: string, old: string) => { await login(own); return m3.endSession({ pool: b }, { refreshToken: old }, "REPLACED"); };
      expect(await Promise.all([swap(x, sy.refreshToken), swap(y, sx.refreshToken)])).toEqual(["ENDED", "ENDED"]);
    }
  });
  it("a mixed storm on three accounts: no deadlock, and every rule still holds", async () => {
    const ids = [await account(), await account(), await account()];
    const tokens: string[] = [];
    const sids: [string, string][] = [];
    for (const id of ids) for (let i = 0; i < 4; i++) { const s = await login(id); tokens.push(s.refreshToken); sids.push([id, s.sessionId]); }
    const pick = <T,>(list: readonly T[], i: number) => list[(i * 7919) % list.length]!;
    await times(400, async (i) => {
      const deps = { pool: pool(i) };
      const [id, sid] = pick(sids, i);
      switch (i % 8) {
        case 0: case 1: case 2: { const r = await m3.refresh(deps, pick(tokens, i), `ip${i}`); if (r.kind === "ROTATED") tokens.push(r.refreshToken); return; }
        case 3: await m3.recordActivity(deps, id, sid); return;
        case 4: await attempt(deps, id, false); return;
        case 5: { const r = await attempt(deps, id, true); if (r.kind === "AUTHENTICATED") { tokens.push(r.refreshToken); sids.push([id, r.sessionId]); } return; }
        case 6: await m3.endSession(deps, { refreshToken: pick(tokens, i) }, "LOGOUT"); return;
        default: if (i % 40 === 7) await m3.raiseVersion(deps, id, "SECURITY_CHANGE"); else await m3.verifySession(deps, id, sid);
      }
    });
    expect(await count("sessions s JOIN identity.accounts a USING (account_id) WHERE s.revoked_at IS NULL AND s.security_version <> a.security_version")).toBe(0);
    expect((await admin.query("SELECT 1 FROM identity.refresh_tokens GROUP BY session_id HAVING count(*) FILTER (WHERE consumed_at IS NULL) <> 1 OR count(*) FILTER (WHERE previous_token_id IS NULL) <> 1")).rowCount).toBe(0);
    expect(await count("sessions s WHERE revoked_reason = 'REFRESH_REUSE' AND NOT EXISTS (SELECT 1 FROM identity.security_events e WHERE e.session_id = s.session_id AND event_type = 'REFRESH_TOKEN_REUSE_DETECTED')")).toBe(0);
  });
});

describe("activity (A6)", () => {
  /** A session whose last activity was long enough ago. */
  const aged = async () => { const id = await account(); const s = await login(id); await admin.query("UPDATE identity.sessions SET created_at = now() - interval '5 minutes', last_activity_at = now() - interval '5 minutes', idle_expires_at = now() + interval '25 minutes' WHERE session_id = $1", [s.sessionId]); return { id, sid: s.sessionId, token: s.refreshToken }; };
  it("extends once a minute, never beyond the absolute deadline", async () => {
    const { id, sid } = await aged();
    expect((await times(10, (i) => m3.recordActivity({ pool: pool(i) }, id, sid))).sort()).toEqual(["EXTENDED", ...Array(9).fill("RECENT")]);
    expect(+(await session(sid)).idle_expires_at).toBeGreaterThan(Date.now() + 29 * 60_000);
    const other = await aged();
    await admin.query("UPDATE identity.sessions SET absolute_expires_at = now() + interval '26 minutes' WHERE session_id = $1", [other.sid]);
    await m3.recordActivity({ pool: a }, other.id, other.sid);
    const row = await session(other.sid);
    expect(row.idle_expires_at).toEqual(row.absolute_expires_at);
  });
  it("does not revive a session that expired while its row was only locked", async () => {
    const { id, sid } = await aged();
    await admin.query("UPDATE identity.sessions SET idle_expires_at = clock_timestamp() + interval '400 milliseconds' WHERE session_id = $1", [sid]);
    const [result] = await queued(SESSION, sid, [() => m3.recordActivity({ pool: a }, id, sid)] as const, () => sleep(600));
    expect(result).toBe("ENDED");
  });
  it.each(["revoked", "version raised", "suspended"])("does not extend: %s while it waited", async (what) => {
    const { id, sid } = await aged();
    const sql = { revoked: "UPDATE identity.sessions SET revoked_at = now(), revoked_reason = 'LOGOUT' WHERE account_id = $1", "version raised": "UPDATE identity.accounts SET security_version = security_version + 1 WHERE account_id = $1", suspended: "UPDATE identity.accounts SET status = 'SUSPENDED' WHERE account_id = $1" }[what]!;
    const [result] = await queued(SESSION, sid, [() => m3.recordActivity({ pool: a }, id, sid)] as const, (holder) => holder.query(sql, [id]));
    expect(result).toBe("ENDED");
  });
  it("activity first, then logout and version change: both win", async () => {
    for (const end of [(x: { id: string; sid: string }) => m3.endSession({ pool: b }, { accountId: x.id, sessionId: x.sid }, "LOGOUT"), (x: { id: string }) => m3.raiseVersion({ pool: b }, x.id, "LOGOUT_ALL")]) {
      const mine = await aged();
      const [activity] = await queued(SESSION, mine.sid, [() => m3.recordActivity({ pool: a }, mine.id, mine.sid), () => end(mine)] as const);
      expect(activity).toBe("EXTENDED");
      expect(await m3.verifySession({ pool: a }, mine.id, mine.sid)).toBe(false);
    }
  });
  it("refuses a session of another account", async () => {
    const mine = await aged();
    const stranger = await account();
    expect(await m3.recordActivity({ pool: a }, stranger, mine.sid)).toBe("ENDED");
    expect(await m3.verifySession({ pool: a }, stranger, mine.sid)).toBe(false);
  });
  it("a read-only server is an outage, never an answer", async () => {
    const mine = await aged();
    const replica = db.runtime({ options: "-c default_transaction_read_only=on" });
    try {
      await expect(m3.verifySession({ pool: replica }, mine.id, mine.sid)).rejects.toThrow("READ_ONLY");
      await expect(m3.recordActivity({ pool: replica }, mine.id, mine.sid)).rejects.toMatchObject({ code: "25006" });
    } finally { await replica.end(); }
  });
});

describe("refusal counts and cleanup (A9)", () => {
  it("a flood causes one write a second and process, and no refusal is lost", async () => {
    let now = Date.parse("2027-01-01T00:00:00Z");
    const processes = [new m3.RejectionCounts(a, () => now), new m3.RejectionCounts(b, () => now)];
    for (let tick = 0; tick < 50; tick++, now += 100) {
      for (const p of processes) for (let i = 0; i < 1000; i++) p.add("RATE_LIMIT_EXCEEDED", i % 2 ? "LOGIN_IP" : "REFRESH_IP");
      await Promise.all(processes.map((p) => p.flush()));
    }
    await Promise.all(processes.map((p) => p.flush(true)));
    for (const p of processes) expect(p.writes).toBeLessThanOrEqual(6);
    expect((await admin.query("SELECT scope, sum(count)::int AS n FROM identity.rejection_counts GROUP BY scope ORDER BY scope")).rows).toEqual([{ scope: "LOGIN_IP", n: 50_000 }, { scope: "REFRESH_IP", n: 50_000 }]);
  });
  it("keeps counts during an outage", async () => {
    const dead = new pg.Pool({ connectionString: "postgresql://x:x@127.0.0.1:1/x" });
    const counts = new m3.RejectionCounts(dead);
    counts.add("CSRF_REJECTED", "LOGIN");
    await expect(counts.flush(true)).rejects.toThrow();
    counts.add("CSRF_REJECTED", "LOGIN");
    Object.assign(counts, { pool: a });
    await counts.flush(true);
    expect((await admin.query("SELECT count::int AS n FROM identity.rejection_counts WHERE event_type = 'CSRF_REJECTED'")).rows).toEqual([{ n: 2 }]);
    await dead.end();
  });
  it("the maintenance role removes only what is old, with everything that hangs on it", async () => {
    const id = await account();
    const [old, recent] = [await login(id), await login(id)];
    for (let i = 0; i < 5; i++) await attempt({ pool: a }, id, false, old.deviceSecret);
    await admin.query("UPDATE identity.sessions SET created_at = now() - interval '40 days', last_activity_at = now() - interval '40 days', idle_expires_at = now() - interval '31 days' WHERE session_id = $1", [old.sessionId]);
    await admin.query("UPDATE identity.sessions SET created_at = now() - interval '40 days', last_activity_at = now() - interval '40 days', idle_expires_at = now() - interval '29 days' WHERE session_id = $1", [recent.sessionId]);
    await admin.query("UPDATE identity.familiar_devices SET created_at = now() - interval '91 days', expires_at = now() - interval '1 day' WHERE token_digest = $1", [m3.digest(old.deviceSecret)]);
    await admin.query("INSERT INTO identity.rejection_counts VALUES ('X', 'X', now() - interval '91 days', 1)");
    const live = await count("familiar_devices WHERE expires_at > now()");
    expect(live).toBeGreaterThan(1);
    expect(await m3.cleanUp(maintenance)).toMatchObject({ sessions: 1, counts: 1 });
    expect([await count("familiar_devices WHERE expires_at > now()"), await count("familiar_devices WHERE expires_at <= now()")]).toEqual([live, 0]);
    expect(await count("refresh_tokens WHERE session_id = $1", old.sessionId)).toBe(0);
    expect(await count("refresh_tokens WHERE session_id = $1", recent.sessionId)).toBe(1);
    expect(await count("authentication_lockouts WHERE account_id = $1 AND device_id IS NOT NULL", id)).toBe(0);
  });
  it.each([true, false])("a device that expires during a login is not deleted under it, right password: %s", async (right) => {
    const id = await account();
    const { deviceSecret } = await login(id);
    const evidence = await m3.readEvidence(a, id, right, deviceSecret);
    await admin.query("UPDATE identity.familiar_devices SET expires_at = clock_timestamp() + interval '300 milliseconds' WHERE account_id = $1", [id]);
    const holder = await admin.connect();
    try {
      await holder.query("BEGIN");
      await holder.query("LOCK TABLE identity.authentication_lockouts IN ACCESS EXCLUSIVE MODE"); // stops the login after it chose the device
      const deciding = m3.decideLogin({ pool: a }, evidence);
      await waiters(1);
      await sleep(400);
      const cleaning = m3.cleanUp(maintenance);
      await waiters(2);
      await holder.query("COMMIT");
      const result = await deciding;
      await cleaning;
      expect(reason(result)).toBe(right ? "AUTHENTICATED" : "COUNTED");
      if (result.kind === "AUTHENTICATED") expect(await count("familiar_devices WHERE token_digest = $1", m3.digest(result.deviceSecret))).toBe(1);
    } finally { await holder.query("ROLLBACK"); holder.release(); }
  });
});
