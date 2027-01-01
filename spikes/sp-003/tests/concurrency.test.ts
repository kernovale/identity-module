import { randomBytes, randomUUID } from "node:crypto";
import { PrismaPg } from "@prisma/adapter-pg";
import { connect, createServer, type AddressInfo } from "node:net";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { PrismaClient } from "../../sp-002/identity/generated/client.ts";
import { createTestDatabase, deployIdentity, type TestDatabase } from "../../sp-002/support/db.ts";
import { classify, sqlState } from "../src/errors.ts";
import {
  admit, changeRole, createSession, digest, invalidateAccount, newToken, recordPasswordFailure, refresh, register, removeRolePermission, reserveEmail, suspendAccount,
} from "../src/operations.ts";

let db: TestDatabase;
let replicaA: PrismaClient;
let replicaB: PrismaClient;
const NOW = new Date("2027-01-01T00:00:00Z");
const later = (ms: number) => new Date(+NOW + ms);
const email = () => `user-${randomUUID()}@example.test`;
const either = (i: number) => (i % 2 === 0 ? replicaA : replicaB);
const times = <T,>(n: number, run: (i: number) => Promise<T>) => Promise.all(Array.from({ length: n }, (_, i) => run(i)));
const count = async (sql: string, values: unknown[] = []) => Number((await db.query("admin", sql, values)).rows[0].n);

beforeAll(async () => {
  db = await createTestDatabase();
  expect((await deployIdentity(db)).code).toBe(0);
  // Two clients with separate pools stand in for two API replicas.
  const make = () => new PrismaClient({
    adapter: new PrismaPg({ connectionString: db.url("runtime"), max: 20 }), transactionOptions: { maxWait: 20_000, timeout: 20_000 } });
  replicaA = make();
  replicaB = make();
});
afterAll(async () => {
  try {
    await Promise.all([replicaA.$disconnect(), replicaB.$disconnect()]);
  } finally {
    await db.drop();
  }
});

/** Runs against a Host whose database defaults to repeatable read. New connections only, so the other clients are unaffected. */
async function withRepeatableReadHost(work: (host: PrismaClient) => Promise<void>): Promise<void> {
  await db.query("admin", `ALTER ROLE ${db.roles.runtime} SET default_transaction_isolation = 'repeatable read'`);
  const host = new PrismaClient({
    adapter: new PrismaPg({ connectionString: db.url("runtime"), max: 20 }), transactionOptions: { maxWait: 20_000, timeout: 20_000 } });
  try {
    expect((await db.query("runtime", "SHOW default_transaction_isolation")).rows[0].default_transaction_isolation).toBe("repeatable read");
    await work(host);
  } finally {
    await db.query("admin", `ALTER ROLE ${db.roles.runtime} RESET default_transaction_isolation`);
    await host.$disconnect();
  }
}

/** Holds an account row lock on a raw connection until released. */
async function holdAccount(accountId: string) {
  const client = new pg.Client({ connectionString: db.url("runtime") });
  await client.connect();
  await client.query("BEGIN");
  await client.query("SELECT 1 FROM identity.accounts WHERE account_id = $1 FOR UPDATE", [accountId]);
  return client;
}
/** Resolves when n backends of this database wait for a lock, so overlap is observed, not assumed. */
async function waitForWaiters(n: number): Promise<void> {
  for (let i = 0; i < 400; i++) {
    if (await count("SELECT count(*) AS n FROM pg_stat_activity WHERE datname = $1 AND wait_event_type = 'Lock'", [db.name]) >= n) return;
    await new Promise((r) => setTimeout(r, 10));
  }
  throw new Error(`never saw ${n} lock waiters`);
}

describe("email claim registry", () => {
  it("lets exactly one of 20 simultaneous registrations win and leaves no orphan account", async () => {
    const address = email();
    const before = await count("SELECT count(*) AS n FROM identity.accounts");
    const results = await times(20, (i) => register(either(i), i % 3 === 0 ? address.toUpperCase() : address, NOW).then(() => "WON" as const, classify));
    expect(results.filter((r) => r === "WON")).toHaveLength(1);
    expect(results.filter((r) => r === "EMAIL_CLAIMED")).toHaveLength(19);
    expect(await count("SELECT count(*) AS n FROM identity.accounts")).toBe(before + 1);
  });

  it("makes registration and an email change compete for one claim", async () => {
    for (let round = 0; round < 10; round++) {
      const owner = await register(replicaA, email(), NOW);
      const address = email();
      const results = await Promise.all([
        register(replicaA, address, NOW).then(() => "WON" as const, classify),
        reserveEmail(replicaB, owner, address, NOW).then(() => "WON" as const, classify),
      ]);
      expect(results.sort()).toEqual(["EMAIL_CLAIMED", "WON"]);
      expect(await count("SELECT count(*) AS n FROM identity.email_change_requests WHERE account_id = $1", [owner]))
        .toBe(await count("SELECT count(*) AS n FROM identity.account_email_claims WHERE account_id = $1 AND claim_type = 'RESERVED'", [owner]));
    }
  });

  it("allows one active change request per account", async () => {
    const owner = await register(replicaA, email(), NOW);
    const results = await times(6, (i) => reserveEmail(either(i), owner, email(), NOW).then(() => "WON" as const, classify));
    expect(results.filter((r) => r === "WON")).toHaveLength(1);
    expect(results.filter((r) => r === "CONFLICT")).toHaveLength(5);
  });
});

describe("refresh rotation", () => {
  it("rotates once, then revokes the family, for 10 simultaneous uses of one token", async () => {
    for (let round = 0; round < 10; round++) {
      const account = await register(replicaA, email(), NOW);
      const { sessionId, token } = await createSession(replicaA, account, NOW);
      const other = await createSession(replicaA, account, NOW);
      const holder = await holdAccount(account);
      const pending = times(10, (i) => refresh(either(i), token, later(1000)));
      await waitForWaiters(10); // all ten are inside the race window
      await holder.query("COMMIT");
      await holder.end();
      const kinds = (await pending).map((r) => r.kind).sort();
      expect(kinds).toEqual([...Array(8).fill("INVALID"), "REUSE_DETECTED", "ROTATED"]);
      const evidence = [sessionId];
      expect(await count("SELECT count(*) AS n FROM identity.sessions WHERE session_id = $1 AND revoked_reason = 'REFRESH_REUSE'", evidence)).toBe(1);
      expect(await count("SELECT count(*) AS n FROM identity.refresh_tokens WHERE session_id = $1 AND revoked_at IS NULL", evidence)).toBe(0);
      expect(await count("SELECT count(*) AS n FROM identity.refresh_tokens WHERE session_id = $1", evidence)).toBe(2);
      expect(await count("SELECT count(*) AS n FROM identity.security_events WHERE session_id = $1 AND event_type = 'REFRESH_TOKEN_REUSE_DETECTED'", evidence)).toBe(1);
      expect((await refresh(replicaB, other.token, later(2000))).kind).toBe("ROTATED"); // other sessions survive
    }
    expect(await count("SELECT count(*) AS n FROM identity.outbox_messages WHERE type = 'REFRESH_REUSE_NOTICE'")).toBe(10);
  });

  it("does not revive a revoked family with the successor token", async () => {
    const account = await register(replicaA, email(), NOW);
    const { token } = await createSession(replicaA, account, NOW);
    const first = await refresh(replicaA, token, NOW);
    expect((await refresh(replicaB, token, NOW)).kind).toBe("REUSE_DETECTED");
    expect(first.kind === "ROTATED" && (await refresh(replicaA, first.token, NOW)).kind).toBe("INVALID");
  });

  it("revalidates after waiting: a version bump committed first wins", async () => {
    const account = await register(replicaA, email(), NOW);
    const { token } = await createSession(replicaA, account, NOW);
    let looked!: () => void;
    let resume!: () => void;
    const hasLooked = new Promise<void>((r) => (looked = r));
    const mayLock = new Promise<void>((r) => (resume = r));
    const pending = refresh(replicaA, token, later(1000), { beforeLock: () => { looked(); return mayLock; } });
    await hasLooked; // refresh has read a valid, current token
    await invalidateAccount(replicaB, account, "PASSWORD_CHANGED", later(500));
    resume();
    expect((await pending).kind).toBe("INVALID");
  });

  it("rejects a stale security version even when the session row was not revoked", async () => {
    const account = await register(replicaA, email(), NOW);
    const { token } = await createSession(replicaA, account, NOW);
    await replicaA.accounts.update({ where: { account_id: account }, data: { security_version: { increment: 1 } } });
    expect((await refresh(replicaA, token, NOW)).kind).toBe("INVALID");
  });

  // Each row changes one thing on an otherwise valid session.
  it.each<[string, string, number]>([
    ["idle deadline", "UPDATE identity.sessions SET idle_expires_at = $2::timestamptz + interval '1 second' WHERE session_id = $1", 1000],
    ["absolute deadline", "UPDATE identity.sessions SET absolute_expires_at = $2::timestamptz + interval '1 second', idle_expires_at = $2::timestamptz + interval '1 second' WHERE session_id = $1", 1000],
    ["suspended account", "UPDATE identity.accounts SET status = 'SUSPENDED', updated_at = $2 WHERE account_id = (SELECT account_id FROM identity.sessions WHERE session_id = $1)", 0],
    ["revoked session", "UPDATE identity.sessions SET revoked_at = $2, revoked_reason = 'X' WHERE session_id = $1", 0],
    ["revoked token", "UPDATE identity.refresh_tokens SET revoked_at = $2 WHERE session_id = $1", 0],
  ])("rejects on its own: %s", async (_name, sql, at) => {
    const account = await register(replicaA, email(), NOW);
    const { sessionId, token } = await createSession(replicaA, account, NOW);
    if (at > 0) await db.query("runtime", sql, [sessionId, NOW]);
    expect(at === 0 || (await refresh(replicaA, token, later(at - 1))).kind === "ROTATED").toBe(true);
    if (at === 0) await db.query("runtime", sql, [sessionId, NOW]);
    const current = at > 0 ? await createSession(replicaA, account, NOW) : { sessionId, token };
    if (at > 0) await db.query("runtime", sql, [current.sessionId, NOW]);
    expect((await refresh(replicaA, current.token, later(at))).kind).toBe("INVALID");
  });

  it("the absolute deadline counts even if the idle deadline were later", async () => {
    // The CHECK constraint forbids this state; the application must not depend on it.
    const other = await createTestDatabase();
    try {
      await deployIdentity(other);
      await other.query("admin", "ALTER TABLE identity.sessions DROP CONSTRAINT sessions_deadline_check");
      const client = new PrismaClient({ adapter: new PrismaPg({ connectionString: other.url("runtime") }) });
      const { token } = await createSession(client, await register(client, email(), NOW), NOW);
      await other.query("admin", "UPDATE identity.sessions SET absolute_expires_at = $1", [later(1000)]);
      expect((await refresh(client, token, later(1000))).kind).toBe("INVALID");
      await client.$disconnect();
    } finally { await other.drop(); }
  });

  it("reads the clock after waiting for the lock", async () => {
    const account = await register(replicaA, email(), NOW);
    const { token } = await createSession(replicaA, account, NOW);
    let now = later(1_799_999); // still valid when the request arrives
    const holder = await holdAccount(account);
    const pending = refresh(replicaA, token, () => now);
    await waitForWaiters(1);
    now = later(1_800_000);
    await holder.query("COMMIT");
    await holder.end();
    expect((await pending).kind).toBe("INVALID");
  });

  it("decides on rows read after the lock, for the session too", async () => {
    const account = await register(replicaA, email(), NOW);
    const { sessionId, token } = await createSession(replicaA, account, NOW);
    const holder = await holdAccount(account);
    const pending = refresh(replicaA, token, NOW);
    await waitForWaiters(1);
    await holder.query("UPDATE identity.sessions SET revoked_at = $2, revoked_reason = 'X' WHERE session_id = $1", [sessionId, NOW]);
    await holder.query("COMMIT");
    await holder.end();
    expect((await pending).kind).toBe("INVALID");
  });

  it("commits nothing when the connection dies mid-transaction", async () => {
    const account = await register(replicaA, email(), NOW);
    const { sessionId, token } = await createSession(replicaA, account, NOW);
    const holder = await holdAccount(account);
    const pending = refresh(replicaA, token, NOW).catch(classify);
    await waitForWaiters(1);
    await db.query("admin", "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND wait_event_type = 'Lock'", [db.name]);
    expect(await pending).toBe("UNAVAILABLE");
    await holder.query("ROLLBACK");
    await holder.end();
    expect(await count("SELECT count(*) AS n FROM identity.refresh_tokens WHERE session_id = $1", [sessionId])).toBe(1);
    expect((await refresh(replicaB, token, NOW)).kind).toBe("ROTATED");
  });
});

describe("constraints hold even without application locking", () => {
  let account: string;
  let a: { sessionId: string; token: string };
  let b: { sessionId: string; token: string };
  beforeAll(async () => {
    account = await register(replicaA, email(), NOW);
    a = await createSession(replicaA, account, NOW);
    b = await createSession(replicaA, account, NOW);
  });
  const token = (session: string, extra: object = {}) => replicaA.refresh_tokens.create({ data: {
    refresh_token_id: randomUUID(), session_id: session, token_digest: digest(newToken()), issued_at: NOW, ...extra } });
  const idOf = async (session: string) => (await replicaA.refresh_tokens.findFirstOrThrow({ where: { session_id: session } })).refresh_token_id;

  it("rejects a second current token in a session", async () => {
    // Has a predecessor, so only the one-current-token index can object.
    await expect(token(a.sessionId, { previous_token_id: await idOf(a.sessionId) }).catch(classify)).resolves.toBe("CONFLICT");
  });
  it("rejects a second family in a session, even after the first ended", async () => {
    const c = await createSession(replicaA, account, NOW);
    await replicaA.refresh_tokens.updateMany({ where: { session_id: c.sessionId }, data: { revoked_at: NOW } });
    await expect(token(c.sessionId).catch(classify)).resolves.toBe("CONFLICT");
  });
  it("rejects a predecessor from another session", async () => {
    const error = await token(a.sessionId, { previous_token_id: await idOf(b.sessionId), consumed_at: NOW }).catch((e: unknown) => e);
    expect(classify(error)).toBe("CONFLICT");
  });
  it("rejects two successors of one token", async () => {
    const previous_token_id = await idOf(a.sessionId);
    await token(a.sessionId, { previous_token_id, consumed_at: NOW });
    await expect(token(a.sessionId, { previous_token_id, consumed_at: NOW }).catch(classify)).resolves.toBe("CONFLICT");
  });
  it("rejects a grant bound to another account's session", async () => {
    const stranger = await register(replicaA, email(), NOW);
    await expect(replicaA.reauthentication_grants.create({ data: {
      grant_id: randomUUID(), account_id: stranger, session_id: a.sessionId, token_digest: digest(newToken()), purpose: "X",
      target_fingerprint: digest("t"), target_key_id: "k1", security_version: 1, created_at: NOW, expires_at: later(1) } }).catch(classify)).resolves.toBe("CONFLICT");
  });
  it.each([
    ["invalid status", "UPDATE identity.accounts SET status = 'NOPE'"],
    ["deleted without timestamp", "UPDATE identity.accounts SET status = 'DELETED'"],
    ["short digest", "UPDATE identity.refresh_tokens SET token_digest = '\\x00'"],
    ["lower-case normalized email", "UPDATE identity.account_email_claims SET normalized_email = lower(normalized_email)"],
    ["non-ASCII normalized email", "UPDATE identity.account_email_claims SET normalized_email = 'É' || normalized_email"],
    ["idle beyond absolute", "UPDATE identity.sessions SET idle_expires_at = absolute_expires_at + interval '1 second'"],
  ])("rejects %s", async (_name, sql) => {
    await expect(db.query("runtime", sql)).rejects.toMatchObject({ code: "23514" });
  });

  // A CHECK that evaluates to NULL passes, so each missing part is tested alone.
  const outbox = (values: string) => `INSERT INTO identity.outbox_messages (message_id, type, status, next_attempt_at, created_at, expires_at,
    payload_ciphertext, payload_key_id, payload_nonce, payload_tag, lease_until, claim_token) VALUES (gen_random_uuid(), 'X', ${values})`;
  const [ok12, ok16] = ["decode(repeat('00', 12), 'hex')", "decode(repeat('00', 16), 'hex')"];
  const pending = (nonce: string, tag: string, lease = "null, null") => outbox(`'PENDING', now(), now(), now(), '\\x01', 'k1', ${nonce}, ${tag}, ${lease}`);
  const actionToken = (purpose: string, target = "null") => `INSERT INTO identity.security_action_tokens (token_id, account_id, purpose, target_normalized_email, format, token_digest, security_version, max_attempts, created_at, expires_at)
    SELECT gen_random_uuid(), account_id, '${purpose}', ${target}, 'LINK', decode(repeat('00', 32), 'hex'), 1, 5, now(), now() FROM identity.accounts LIMIT 1`;
  const change = (target: string) => `INSERT INTO identity.email_change_requests (request_id, account_id, target_normalized_email, target_original_email, status, security_version, requested_at, expires_at)
    SELECT gen_random_uuid(), account_id, '${target}', 'x', 'PENDING', 1, now(), now() FROM identity.accounts LIMIT 1`;
  it("accepts complete outbox, token and email change rows", async () => {
    for (const sql of [pending(ok12, ok16), actionToken("PASSWORD_RESET", "'A@EXAMPLE.TEST'"), change("NEW@EXAMPLE.TEST")]) {
      expect((await db.query("runtime", sql)).rowCount).toBe(1);
    }
  });
  it.each([
    ["outbox payload without nonce and tag", pending("null", "null")],
    ["outbox payload without nonce", pending("null", ok16)],
    ["outbox payload without tag", pending(ok12, "null")],
    ["pending outbox row with half a lease", pending(ok12, ok16, "now(), null")],
    ["reset token without its address", actionToken("PASSWORD_RESET")],
    ["email change token without its request", actionToken("EMAIL_CHANGE_VERIFICATION")],
    ["lower-case email change target", change("new@example.test")],
  ])("rejects %s", async (_name, sql) => {
    await expect(db.query("runtime", sql)).rejects.toMatchObject({ code: "23514" });
  });
});

describe("counters", () => {
  it("counts simultaneous failures exactly, locks at five and never extends the lock", async () => {
    const account = await register(replicaA, email(), NOW);
    const results = await times(12, (i) => recordPasswordFailure(either(i), account, NOW));
    expect(results.filter((r) => r.kind === "COUNTED")).toHaveLength(4);
    expect(results.filter((r) => r.kind === "LOCKED")).toEqual([{ kind: "LOCKED", until: later(60_000) }]);
    expect(results.filter((r) => r.kind === "BLOCKED")).toHaveLength(7);
    await recordPasswordFailure(replicaA, account, later(59_999));
    const row = await replicaA.authentication_lockouts.findFirstOrThrow({ where: { account_id: account } });
    expect(row.locked_until).toEqual(later(60_000));
  });

  it("forgets failures once the 15-minute window has passed", async () => {
    const account = await register(replicaA, email(), NOW);
    for (let i = 0; i < 4; i++) await recordPasswordFailure(replicaA, account, NOW);
    expect(await recordPasswordFailure(replicaA, account, later(900_000))).toEqual({ kind: "COUNTED", count: 1 });
  });

  it("reads the lockout clock after waiting for the lock", async () => {
    const account = await register(replicaA, email(), NOW);
    for (let i = 0; i < 4; i++) await recordPasswordFailure(replicaA, account, NOW);
    let now = later(899_999); // a fifth failure now would lock the account
    const holder = await holdAccount(account);
    const pending = recordPasswordFailure(replicaA, account, () => now);
    await waitForWaiters(1);
    now = later(900_000);
    await holder.query("COMMIT");
    await holder.end();
    expect(await pending).toEqual({ kind: "COUNTED", count: 1 });
  });

  it("escalates 1, 2, 4, 8, 15 minutes and caps there", async () => {
    const account = await register(replicaA, email(), NOW);
    let now = NOW;
    const minutes: number[] = [];
    for (let round = 0; round < 6; round++) {
      for (let i = 0; i < 5; i++) {
        const result = await recordPasswordFailure(replicaA, account, now);
        if (result.kind === "LOCKED") { minutes.push((+result.until - +now) / 60_000); now = result.until; }
      }
    }
    expect(minutes).toEqual([1, 2, 4, 8, 15, 15]);
  });

  it("admits exactly the budget across replicas", async () => {
    const identifier = new Uint8Array(randomBytes(32));
    const results = await times(60, (i) => admit(either(i), "LOGIN_IP", identifier, 30, 60, NOW));
    expect(results.filter(Boolean)).toHaveLength(30);
    expect(await admit(replicaA, "LOGIN_IP", identifier, 30, 60, later(60_000))).toBe(true); // next window
  });

  it("admits exactly the budget when the database defaults to repeatable read", async () => {
    await withRepeatableReadHost(async (host) => {
      const identifier = new Uint8Array(randomBytes(32));
      const results = await times(60, () => admit(host, "LOGIN_IP", identifier, 30, 60, NOW).catch(classify));
      expect(results.filter((r) => r === true)).toHaveLength(30);
      expect(results.filter((r) => r === false)).toHaveLength(30);
    });
  });
});

describe("lock order", () => {
  it("CONTROL: opposite account order deadlocks", async () => {
    const [x, y] = [await register(replicaA, email(), NOW), await register(replicaA, email(), NOW)];
    const [ca, cb] = [await holdAccount(x), await holdAccount(y)];
    const lock = (c: pg.Client, id: string) => c.query("SELECT 1 FROM identity.accounts WHERE account_id = $1 FOR UPDATE", [id]).then(() => "ok", (e: { code: string }) => e.code);
    const results = await Promise.all([lock(ca, y), lock(cb, x)]);
    await Promise.all([ca.end(), cb.end()]);
    expect(results.sort()).toEqual(["40P01", "ok"]);
  });

  it("always waits on the lowest account id first and holds nothing else meanwhile", async () => {
    const [low, high] = [await register(replicaA, email(), NOW), await register(replicaA, email(), NOW)].sort() as [string, string];
    const holder = await holdAccount(low);
    const pending = [suspendAccount(replicaA, low, high, NOW), suspendAccount(replicaB, high, low, NOW)];
    await waitForWaiters(2);
    await expect(db.query("runtime", "SELECT 1 FROM identity.accounts WHERE account_id = $1 FOR UPDATE NOWAIT", [high])).resolves.toBeDefined();
    await holder.query("COMMIT");
    await holder.end();
    expect(await Promise.all(pending)).toEqual(["DENIED", "DENIED"]); // neither holds the permission
  });

  it("two administrators suspending each other: one wins, the other is re-checked and denied", async () => {
    const { rows } = await db.query("admin", `WITH r AS (INSERT INTO identity.roles VALUES (gen_random_uuid(), 'SUSPENDER', 'CUSTOM', false, 'ACTIVE', 'S', null, now(), now()) RETURNING role_id),
      p AS (INSERT INTO identity.permissions VALUES (gen_random_uuid(), 'identity.account.suspend', 'ACTIVE', null, now(), now()) RETURNING permission_id),
      rp AS (INSERT INTO identity.role_permissions SELECT role_id, permission_id, now() FROM r, p) SELECT role_id FROM r`);
    for (let round = 0; round < 15; round++) {
      const pair = [await register(replicaA, email(), NOW), await register(replicaA, email(), NOW)] as const;
      for (const id of pair) await replicaA.account_roles.create({ data: { account_id: id, role_id: rows[0].role_id, assigned_at: NOW } });
      const results = await Promise.all([suspendAccount(replicaA, pair[0], pair[1], NOW), suspendAccount(replicaB, pair[1], pair[0], NOW)]);
      expect(results.sort()).toEqual(["DENIED", "DONE"]);
    }
  });

  it("two administrators revoking each other's role: account locks and the re-check stop the second", async () => {
    const { rows } = await db.query("admin", `WITH r AS (INSERT INTO identity.roles VALUES (gen_random_uuid(), 'ASSIGNER', 'CUSTOM', false, 'ACTIVE', 'A', null, now(), now()) RETURNING role_id),
      p AS (INSERT INTO identity.permissions VALUES (gen_random_uuid(), 'identity.role.assign', 'ACTIVE', null, now(), now()) RETURNING permission_id),
      rp AS (INSERT INTO identity.role_permissions SELECT role_id, permission_id, now() FROM r, p) SELECT role_id FROM r`);
    const role = rows[0].role_id as string;
    for (let round = 0; round < 15; round++) {
      const pair = [await register(replicaA, email(), NOW), await register(replicaA, email(), NOW)] as const;
      for (const id of pair) await replicaA.account_roles.create({ data: { account_id: id, role_id: role, assigned_at: NOW } });
      const results = await Promise.all([
        changeRole(replicaA, pair[0], pair[1], role, "REVOKE", NOW), changeRole(replicaB, pair[1], pair[0], role, "REVOKE", NOW)]);
      expect(results.sort()).toEqual(["DENIED", "DONE"]);
    }
  });

  describe("two administrators removing the same authority from each other's role", () => {
    async function setup() {
      const permission = (await db.query("admin", `INSERT INTO identity.permissions VALUES (gen_random_uuid(), 'identity.role.manage', 'ACTIVE', null, now(), now())
        ON CONFLICT (code) DO UPDATE SET status = 'ACTIVE' RETURNING permission_id`)).rows[0].permission_id as string;
      const admin = async () => {
        const account = await register(replicaA, email(), NOW);
        const role = randomUUID();
        // Prisma always sends the defaults of type and protected, which runtime may not set.
        await replicaA.$executeRaw`INSERT INTO identity.roles (role_id, code, status, name, created_at, updated_at)
          VALUES (${role}::uuid, ${`R${randomBytes(6).toString("hex").toUpperCase()}`}, 'ACTIVE', 'R', ${NOW}, ${NOW})`;
        await replicaA.role_permissions.create({ data: { role_id: role, permission_id: permission, granted_at: NOW } });
        await replicaA.account_roles.create({ data: { account_id: account, role_id: role, assigned_at: NOW } });
        return { account, role };
      };
      return { permission, a: await admin(), b: await admin() };
    }

    it("CONTROL: without the gate both succeed and nobody is left with authority", async () => {
      const { permission, a, b } = await setup();
      let arrived = 0;
      let open!: () => void;
      const both = new Promise<void>((r) => (open = r));
      const beforeWrite = () => { if (++arrived === 2) open(); return both; };
      const results = await Promise.all([
        removeRolePermission(replicaA, a.account, b.role, permission, NOW, { skipGate: true, beforeWrite }),
        removeRolePermission(replicaB, b.account, a.role, permission, NOW, { skipGate: true, beforeWrite })]);
      expect(results).toEqual(["DONE", "DONE"]);
    });

    it("with the gate exactly one succeeds", async () => {
      for (let round = 0; round < 15; round++) {
        const { permission, a, b } = await setup();
        const results = await Promise.all([
          removeRolePermission(replicaA, a.account, b.role, permission, NOW), removeRolePermission(replicaB, b.account, a.role, permission, NOW)]);
        expect(results.sort()).toEqual(["DENIED", "DONE"]);
      }
    });
  });

  const adminId = async (sql: string) => (await db.query("admin", sql)).rows[0].id as string;
  const permissionId = (code: string) => adminId(`INSERT INTO identity.permissions VALUES (gen_random_uuid(), '${code}', 'ACTIVE', null, now(), now()) ON CONFLICT (code) DO UPDATE SET status = 'ACTIVE' RETURNING permission_id AS id`);

  it("refuses protected and retired roles and suspended targets, and records each change", async () => {
    const admin = adminId;
    const [assign, suspend] = [await permissionId("identity.role.assign"), await permissionId("identity.account.suspend")];
    const role = (code: string, type: string, isProtected: boolean, status: string) => admin(`INSERT INTO identity.roles VALUES (gen_random_uuid(), '${code}', '${type}', ${isProtected}, '${status}', 'x', null, now(), now()) RETURNING role_id AS id`);
    const [granter, plain, guarded, retired] = [await role("GRANTER", "SYSTEM", false, "ACTIVE"), await role("PLAIN", "CUSTOM", false, "ACTIVE"), await role("GUARDED", "SYSTEM", true, "ACTIVE"), await role("RETIRED", "CUSTOM", false, "RETIRED")];
    await db.query("admin", "INSERT INTO identity.role_permissions VALUES ($1, $2, now()), ($1, $3, now())", [granter, assign, suspend]);
    const [actor, target] = [await register(replicaA, email(), NOW), await register(replicaA, email(), NOW)];
    await db.query("admin", "INSERT INTO identity.account_roles VALUES ($1, $2, now(), null)", [actor, granter]);
    expect(await changeRole(replicaA, actor, target, guarded, "ASSIGN", NOW)).toBe("DENIED");
    expect(await changeRole(replicaA, actor, target, retired, "ASSIGN", NOW)).toBe("DENIED");
    expect(await changeRole(replicaA, actor, target, plain, "ASSIGN", NOW)).toBe("DONE");
    expect(await count("SELECT count(*) AS n FROM identity.security_events WHERE event_type = 'ROLE_ASSIGNED' AND actor_account_id = $1 AND subject_account_id = $2", [actor, target])).toBe(1);
    expect(await suspendAccount(replicaA, actor, target, NOW)).toBe("DONE");
    expect(await count("SELECT count(*) AS n FROM identity.security_events WHERE event_type = 'ACCOUNT_SUSPENDED' AND actor_account_id = $1 AND subject_account_id = $2", [actor, target])).toBe(1);
    expect(await changeRole(replicaA, actor, target, plain, "ASSIGN", NOW)).toBe("DENIED");
  });

  it("takes the gate before any account, in every role operation", async () => {
    const [actor, target] = [await register(replicaA, email(), NOW), await register(replicaA, email(), NOW)];
    const gate = new pg.Client({ connectionString: db.url("runtime") });
    await gate.connect();
    await gate.query("BEGIN");
    await gate.query("SELECT singleton FROM identity.authorization_gate FOR UPDATE");
    const pending = [changeRole(replicaA, actor, target, randomUUID(), "ASSIGN", NOW), removeRolePermission(replicaB, actor, randomUUID(), randomUUID(), NOW)];
    try {
      await waitForWaiters(2); // both wait for the gate, so neither may hold an account
      await expect(db.query("runtime", "SELECT 1 FROM identity.accounts WHERE account_id = ANY($1) FOR UPDATE NOWAIT", [[actor, target]])).resolves.toBeDefined();
    } finally {
      await gate.end(); // releases the gate also when a check fails, or the waiters would block the cleanup
    }
    expect(await Promise.all(pending)).toEqual(["DENIED", "DENIED"]);
  });

  it("still serializes when the database defaults to repeatable read", async () => {
    // A snapshot taken before the wait would hide the other administrator's change, without any error.
    const permission = await permissionId("identity.role.manage");
    const admin = async () => {
      const [account, role] = [await register(replicaA, email(), NOW), await adminId(`INSERT INTO identity.roles VALUES (gen_random_uuid(), 'RR${randomBytes(6).toString("hex").toUpperCase()}', 'CUSTOM', false, 'ACTIVE', 'x', null, now(), now()) RETURNING role_id AS id`)];
      await db.query("admin", "INSERT INTO identity.role_permissions VALUES ($1, $2, now())", [role, permission]);
      await db.query("admin", "INSERT INTO identity.account_roles VALUES ($1, $2, now(), null)", [account, role]);
      return { account, role };
    };
    const [a, b] = [await admin(), await admin()];
    await withRepeatableReadHost(async (host) => {
      const gate = new pg.Client({ connectionString: db.url("runtime") });
      await gate.connect();
      let pending;
      try {
        await gate.query("BEGIN");
        await gate.query("SELECT singleton FROM identity.authorization_gate FOR UPDATE");
        pending = Promise.all([removeRolePermission(host, a.account, b.role, permission, NOW), removeRolePermission(host, b.account, a.role, permission, NOW)]);
        await waitForWaiters(2);
      } finally {
        await gate.end();
      }
      expect((await pending).sort()).toEqual(["DENIED", "DONE"]);
    });
  });

  it("keeps the gate out of reach of the product role, also by the old advisory lock", async () => {
    await expect(db.query("product", "SELECT singleton FROM identity.authorization_gate FOR UPDATE")).rejects.toMatchObject({ code: "42501" });
    await expect(db.query("product", "BEGIN; LOCK TABLE identity.authorization_gate IN ACCESS SHARE MODE")).rejects.toMatchObject({ code: "42501" });
    const product = new pg.Client({ connectionString: db.url("product") });
    await product.connect();
    try {
      await product.query("BEGIN");
      await product.query("SELECT pg_advisory_xact_lock(hashtext('kernovale.identity'), hashtext('authorization'))");
      const [actor, target] = [await register(replicaA, email(), NOW), await register(replicaA, email(), NOW)];
      const waited = new Promise((_, reject) => setTimeout(() => reject(new Error("blocked by the product role")), 3_000).unref());
      expect(await Promise.race([changeRole(replicaA, actor, target, randomUUID(), "ASSIGN", NOW), waited])).toBe("DENIED");
    } finally {
      await product.end();
    }
  });

  it("refuses role changes when the gate row is missing, and changes nothing", async () => {
    const { rows } = await db.query("admin", `WITH r AS (INSERT INTO identity.roles VALUES (gen_random_uuid(), 'NO_GATE', 'CUSTOM', false, 'ACTIVE', 'x', null, now(), now()) RETURNING role_id)
      INSERT INTO identity.role_permissions SELECT role_id, $1::uuid, now() FROM r RETURNING role_id, permission_id`, [await permissionId("identity.role.assign")]);
    await db.query("admin", "INSERT INTO identity.role_permissions VALUES ($1, $2, now())", [rows[0].role_id, await permissionId("identity.role.manage")]);
    const [actor, target] = [await register(replicaA, email(), NOW), await register(replicaA, email(), NOW)];
    await db.query("admin", "INSERT INTO identity.account_roles VALUES ($1, $2, now(), null)", [actor, rows[0].role_id]);
    await db.query("admin", "DELETE FROM identity.authorization_gate");
    try {
      await expect(changeRole(replicaA, actor, target, rows[0].role_id, "ASSIGN", NOW)).rejects.toThrow("gate row is missing");
      await expect(removeRolePermission(replicaA, actor, rows[0].role_id, rows[0].permission_id, NOW)).rejects.toThrow("gate row is missing");
    } finally {
      await db.query("admin", "INSERT INTO identity.authorization_gate VALUES (true)");
    }
    expect(await count("SELECT count(*) AS n FROM identity.account_roles WHERE account_id = $1", [target])).toBe(0);
    expect(await count("SELECT count(*) AS n FROM identity.role_permissions WHERE role_id = $1", [rows[0].role_id])).toBe(2);
    expect(await changeRole(replicaA, actor, target, rows[0].role_id, "ASSIGN", NOW)).toBe("DONE"); // the actor was authorized all along
  });

  it("mixed administration with overlapping actors and targets never deadlocks", async () => {
    const before = await count("SELECT deadlocks AS n FROM pg_stat_database WHERE datname = $1", [db.name]);
    const accounts = await times(4, (i) => register(either(i), email(), NOW));
    const pick = (i: number) => accounts[i % 4]!;
    // Every actor is authorized, so the write paths run too.
    const role = (code: string) => adminId(`INSERT INTO identity.roles VALUES (gen_random_uuid(), '${code}', 'CUSTOM', false, 'ACTIVE', 'x', null, now(), now()) RETURNING role_id AS id`);
    const [admins, plain] = [await role("MIX_ADMIN"), await role("MIX_PLAIN")];
    for (const code of ["identity.role.assign", "identity.role.manage", "identity.account.suspend"]) {
      await db.query("admin", "INSERT INTO identity.role_permissions VALUES ($1, $2, now())", [admins, await permissionId(code)]);
    }
    for (const id of accounts) await db.query("admin", "INSERT INTO identity.account_roles VALUES ($1, $2, now(), null)", [id, admins]);
    const done = { suspend: 0, assign: 0, revoke: 0, permission: 0 };
    const tally = (key: keyof typeof done, result: string) => { if (result === "DONE") done[key]++; };
    const failures: unknown[] = [];
    await times(24, async (i) => {
      for (let step = 0; step < 8; step++) {
        const [actor, target] = [pick(i + step), pick(i * 3 + step + 1)];
        try {
          const operation = (i * 5 + step) % 5;
          if (operation === 0) {
            const result = await suspendAccount(either(i), actor, target, NOW);
            tally("suspend", result);
            if (result === "DONE") await db.query("runtime", "UPDATE identity.accounts SET status = 'ACTIVE' WHERE account_id = $1", [target]);
          } else if (operation === 1) tally("assign", await changeRole(either(i), actor, target, plain, "ASSIGN", NOW));
          else if (operation === 2) tally("revoke", await changeRole(either(i), actor, target, plain, "REVOKE", NOW));
          else if (operation === 3) tally("permission", await removeRolePermission(either(i), actor, plain, randomUUID(), NOW));
          else await invalidateAccount(either(i), target, "LOGOUT_ALL", NOW);
        } catch (error) { failures.push({ kind: classify(error), state: sqlState(error) }); }
      }
    });
    expect(failures).toEqual([]);
    expect(Math.min(...Object.values(done))).toBeGreaterThan(0);
    await db.query("admin", "SELECT pg_stat_force_next_flush()");
    expect(await count("SELECT deadlocks AS n FROM pg_stat_database WHERE datname = $1", [db.name])).toBe(before);
  });

  it("survives a mixed workload on the same accounts with no deadlock and intact invariants", async () => {
    const before = await count("SELECT deadlocks AS n FROM pg_stat_database WHERE datname = $1", [db.name]);
    const accounts = await times(3, (i) => register(either(i), email(), NOW));
    const failures: unknown[] = [];
    await times(24, async (i) => {
      const client = either(i);
      const account = accounts[i % accounts.length]!;
      for (let step = 0; step < 8; step++) {
        try {
          if ((i + step) % 4 === 0) await invalidateAccount(client, account, "LOGOUT_ALL", NOW);
          else if ((i + step) % 4 === 1) await recordPasswordFailure(client, account, NOW);
          else {
            const { token } = await createSession(client, account, NOW);
            await Promise.all([refresh(replicaA, token, NOW), refresh(replicaB, token, NOW)]);
          }
        } catch (error) { failures.push({ kind: classify(error), state: sqlState(error), error }); }
      }
    });
    expect(failures).toEqual([]);
    await db.query("admin", "SELECT pg_stat_force_next_flush()");
    expect(await count("SELECT deadlocks AS n FROM pg_stat_database WHERE datname = $1", [db.name])).toBe(before);
    expect(await count(`SELECT count(*) AS n FROM identity.sessions s JOIN identity.refresh_tokens t USING (session_id)
      WHERE s.revoked_at IS NOT NULL AND t.revoked_at IS NULL AND s.account_id = ANY($1)`, [accounts])).toBe(0);
    expect(await count(`SELECT count(*) AS n FROM identity.sessions s JOIN identity.accounts a USING (account_id)
      WHERE s.revoked_at IS NULL AND s.security_version <> a.security_version AND a.account_id = ANY($1)`, [accounts])).toBe(0);
  });
});

describe("error mapping", () => {
  it("maps a real deadlock to a retryable outcome", async () => {
    const pair = [await register(replicaA, email(), NOW), await register(replicaA, email(), NOW)] as const;
    let arrived = 0;
    let open!: () => void;
    const both = new Promise<void>((r) => (open = r));
    const cross = (client: PrismaClient, first: string, second: string) => client.$transaction(async (tx) => {
      await tx.$queryRaw`SELECT 1 FROM identity.accounts WHERE account_id = ${first}::uuid FOR UPDATE`;
      if (++arrived === 2) open();
      await both;
      await tx.$queryRaw`SELECT 1 FROM identity.accounts WHERE account_id = ${second}::uuid FOR UPDATE`;
      return "OK";
    }).catch((error: unknown) => `${sqlState(error)} ${classify(error)}`);
    const results = await Promise.all([cross(replicaA, pair[0], pair[1]), cross(replicaB, pair[1], pair[0])]);
    expect(results.sort()).toEqual(["40P01 RETRY", "OK"]);
  });

  it("maps a lock timeout to a retryable outcome", async () => {
    const account = await register(replicaA, email(), NOW);
    const holder = await holdAccount(account);
    const error = await replicaA.$transaction(async (tx) => {
      await tx.$executeRaw`SET LOCAL lock_timeout = '50ms'`;
      await tx.$queryRaw`SELECT 1 FROM identity.accounts WHERE account_id = ${account}::uuid FOR UPDATE`;
    }).catch((e: unknown) => e);
    await holder.query("ROLLBACK");
    await holder.end();
    expect([sqlState(error), classify(error)]).toEqual(["55P03", "RETRY"]);
  });

  it("maps an exhausted connection pool to unavailable", async () => {
    const small = new PrismaClient({ adapter: new PrismaPg({ connectionString: db.url("runtime"), max: 1, connectionTimeoutMillis: 200 }) });
    const busy = small.$transaction(async (tx) => { await tx.$queryRaw`SELECT 1 AS x FROM pg_sleep(1)`; });
    await new Promise((r) => setTimeout(r, 100));
    expect(await refresh(small, newToken(), NOW).catch(classify)).toBe("UNAVAILABLE");
    await busy;
    await small.$disconnect();
  });

  it("reports an unknown outcome when the connection dies at COMMIT, and the change may exist", async () => {
    const account = await register(replicaA, email(), NOW);
    const { sessionId, token } = await createSession(replicaA, account, NOW);
    const target = new URL(db.url("runtime"));
    const upstream = { host: target.hostname, port: Number(target.port) };
    // Forwards COMMIT to the server but cuts the line before the reply returns.
    const proxy = createServer((client) => {
      const server = connect(upstream);
      let cut = false;
      const close = () => { client.destroy(); server.destroy(); };
      client.on("data", (d) => {
        if (/COMMIT(?!TED)/.test(d.toString("latin1"))) { cut = true; setTimeout(close, 200); } // COMMIT, not READ COMMITTED
        server.write(d);
      });
      server.on("data", (d) => { if (!cut) client.write(d); });
      for (const socket of [client, server]) socket.on("error", close).on("close", close);
    });
    await new Promise<void>((r) => proxy.listen(0, "127.0.0.1", r));
    target.port = String((proxy.address() as AddressInfo).port);
    const cutOff = new PrismaClient({ adapter: new PrismaPg({ connectionString: target.toString() }) });
    try {
      expect(await refresh(cutOff, token, NOW).catch(classify)).toBe("OUTCOME_UNKNOWN");
      expect(await count("SELECT count(*) AS n FROM identity.refresh_tokens WHERE session_id = $1", [sessionId])).toBe(2);
    } finally {
      await cutOff.$disconnect().catch(() => undefined);
      proxy.close();
    }
  });

  it.each([
    ["statement timeout", "SET LOCAL statement_timeout = '20ms'", "SELECT 1 AS x FROM pg_sleep(1)"],
    ["read-only server", "SET TRANSACTION READ ONLY", "UPDATE identity.accounts SET updated_at = now()"],
  ])("maps %s to unavailable", async (_name, setup, sql) => {
    const error = await replicaA.$transaction(async (tx) => { await tx.$executeRawUnsafe(setup); await tx.$executeRawUnsafe(sql); }).catch((e: unknown) => e);
    expect(classify(error)).toBe("UNAVAILABLE");
  });

  it("maps wrong credentials, a missing database and refused TLS to unavailable", async () => {
    const [badPassword, noDatabase, noTls] = [new URL(db.url("runtime")), new URL(db.url("runtime")), new URL(db.url("runtime"))];
    noTls.searchParams.set("sslmode", "require");
    badPassword.password = "wrong";
    noDatabase.pathname = "/spike_missing";
    for (const url of [badPassword, noDatabase, noTls]) {
      const client = new PrismaClient({ adapter: new PrismaPg({ connectionString: url.toString() }) });
      expect(await client.accounts.count().catch(classify)).toBe("UNAVAILABLE");
      await client.$disconnect();
    }
  });

  it("maps an unreachable database to unavailable, never to invalid credentials", async () => {
    const down = new PrismaClient({ adapter: new PrismaPg({ connectionString: "postgresql://x@127.0.0.1:1/x" }) });
    await expect(refresh(down, newToken(), NOW).catch(classify)).resolves.toBe("UNAVAILABLE");
    await down.$disconnect();
  });
});
