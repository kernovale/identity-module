import { randomBytes, randomUUID } from "node:crypto";
import { PrismaPg } from "@prisma/adapter-pg";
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
  await Promise.all([replicaA.$disconnect(), replicaB.$disconnect()]);
  await db.drop();
});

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

  it("rejects at the exact idle and absolute deadlines", async () => {
    const account = await register(replicaA, email(), NOW);
    const { token } = await createSession(replicaA, account, NOW);
    expect((await refresh(replicaA, token, later(1_800_000))).kind).toBe("INVALID");
    expect((await refresh(replicaA, token, later(1_799_999))).kind).toBe("ROTATED");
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
    await expect(token(a.sessionId).catch(classify)).resolves.toBe("CONFLICT");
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
      target_fingerprint: digest("t"), security_version: 1, created_at: NOW, expires_at: later(1) } }).catch(classify)).resolves.toBe("CONFLICT");
  });
  it.each([
    ["invalid status", "UPDATE identity.accounts SET status = 'NOPE'"],
    ["deleted without timestamp", "UPDATE identity.accounts SET status = 'DELETED'"],
    ["short digest", "UPDATE identity.refresh_tokens SET token_digest = '\\x00'"],
    ["lower-case normalized email", "UPDATE identity.account_email_claims SET normalized_email = lower(normalized_email)"],
    ["idle beyond absolute", "UPDATE identity.sessions SET idle_expires_at = absolute_expires_at + interval '1 second'"],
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
      const permission = (await replicaA.permissions.upsert({ where: { code: "identity.role.manage" }, update: {},
        create: { permission_id: randomUUID(), code: "identity.role.manage", status: "ACTIVE", created_at: NOW, updated_at: NOW } })).permission_id;
      const admin = async () => {
        const account = await register(replicaA, email(), NOW);
        const role = randomUUID();
        await replicaA.roles.create({ data: { role_id: role, code: `R${randomBytes(6).toString("hex").toUpperCase()}`, type: "CUSTOM", status: "ACTIVE", name: "R", created_at: NOW, updated_at: NOW } });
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

  it("maps an unreachable database to unavailable, never to invalid credentials", async () => {
    const down = new PrismaClient({ adapter: new PrismaPg({ connectionString: "postgresql://x@127.0.0.1:1/x" }) });
    await expect(refresh(down, newToken(), NOW).catch(classify)).resolves.toBe("UNAVAILABLE");
    await down.$disconnect();
  });
});
