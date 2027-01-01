import { randomUUID } from "node:crypto";
import { setTimeout as sleep } from "node:timers/promises";
import type { Transaction } from "@kernovale/identity-core";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { connect } from "../src/client.js";
import { inTransaction } from "../src/transaction.js";
import { clear, clearLimits, codeMode, createApi, createDatabase, DONE, EMAIL, FAILED, HASH, INVALID, KEY, linkMode, PASSWORD, type Api, type TestDatabase } from "./support.js";

let db: TestDatabase;
let apis: [Api, Api];
const many = { limits: { registrationsPerIpPer15Minutes: 30, resendsPerIpPer15Minutes: 30, confirmationsPerIpPerMinute: 60 } };
beforeAll(async () => { db = await createDatabase(); });
beforeEach(async () => { await clear(db); apis = [await createApi(db.replica(), { ...linkMode, ...many }), await createApi(db.replica(), { ...linkMode, ...many })]; });
afterEach(async () => { await db.endSessions(); await db.closeReplicas(); });
afterAll(() => db.close());

const api = (i = 0): Api => apis[i % 2] as Api;
const times = <T>(n: number, run: (i: number) => Promise<T>) => Promise.all(Array.from({ length: n }, (_, i) => run(i)));
const statuses = async () => (await db.query<{ status: string }>("SELECT status FROM identity.accounts ORDER BY created_at, status")).map((row) => row.status);
const count = async (sql: string) => (await db.query(sql)).length;
const secretOf = () => apis.flatMap((a) => (a.secret() ? [a.secret()] : [])).at(-1) ?? "";
/** Locks the only account, runs `start`, waits until `waiters` connections hang, runs `change` under the lock, then lets go. */
async function whileLocked<T>(start: () => Promise<T>, change: (sql: (text: string, values?: unknown[]) => Promise<unknown>) => Promise<void>, waiters = 1): Promise<T> {
  const session = await db.session();
  await session.query("SELECT 1 FROM identity.accounts FOR UPDATE");
  const result = start();
  result.catch(() => undefined);
  await db.waiting(waiters);
  await change((text, values) => session.query(text, values));
  await session.query("COMMIT");
  return result;
}

describe("registration", () => {
  it("creates one account for 20 simultaneous requests on two replicas", async () => {
    expect(await times(20, (i) => api(i).register(i % 3 ? EMAIL : EMAIL.toLowerCase()))).toEqual(Array(20).fill(DONE));
    expect(await statuses()).toEqual(["PENDING_VERIFICATION"]);
    expect(await count("SELECT 1 FROM identity.password_credentials")).toBe(1);
    expect(await count("SELECT 1 FROM identity.outbox_messages")).toBe(20);
    expect(await count("SELECT 1 FROM identity.outbox_messages WHERE type <> 'DISCARDED'")).toBeLessThanOrEqual(1);
  });

  it("replaces an expired account once when many register at the same moment", async () => {
    await api().register(EMAIL, "chosen by a stranger");
    await db.query("UPDATE identity.account_email_claims SET expires_at = now() - interval '1 second'");
    await clearLimits(db);
    expect(await whileLocked(() => times(10, (i) => api(i).register()), () => Promise.resolve(), 10)).toEqual(Array(10).fill(DONE));
    expect(await statuses()).toEqual(["DELETED", "PENDING_VERIFICATION"]);
    expect(await count("SELECT 1 FROM identity.password_credentials")).toBe(1);
    expect(await count("SELECT 1 FROM identity.security_events WHERE event_type = 'ACCOUNT_DELETED'")).toBe(1);
    expect(await count("SELECT 1 FROM identity.security_action_tokens WHERE consumed_at IS NULL AND invalidated_at IS NULL")).toBe(1);
  });

  it("reads the clock after the lock: a registration that ends during the wait is replaced", async () => {
    await api().register(EMAIL, "chosen by a stranger");
    await clearLimits(db);
    await db.query("UPDATE identity.account_email_claims SET expires_at = clock_timestamp() + interval '600 milliseconds'");
    expect(await whileLocked(() => api().register(), () => sleep(700))).toEqual(DONE);
    expect(await statuses()).toEqual(["DELETED", "PENDING_VERIFICATION"]);
  });

  it("does not touch an account that was activated during the wait", async () => {
    await api().register();
    const secret = api().secret();
    await clearLimits(db);
    await db.query("UPDATE identity.account_email_claims SET expires_at = clock_timestamp() - interval '1 second'");
    await whileLocked(() => api(1).register(EMAIL, "another fine passphrase"), async (sql) => {
      await sql("UPDATE identity.accounts SET status = 'ACTIVE', activated_at = now()");
      await sql("UPDATE identity.account_email_claims SET verified_at = now(), expires_at = NULL");
    });
    expect(await statuses()).toEqual(["ACTIVE"]);
    expect(await api().confirm(PASSWORD, secret)).toEqual(INVALID);
    expect(api(1).mails.map((m) => m.type)).toEqual(["ACCOUNT_EXISTS_NOTICE"]);
  });
});

describe("lock by address", () => {
  const unit = () => db.replica().unitOfWork;
  const move = async (sql: (text: string, values?: unknown[]) => Promise<unknown>, next: string | undefined) => {
    await sql("DELETE FROM identity.account_email_claims");
    await sql("UPDATE identity.accounts SET status = 'DELETED', deleted_at = now()");
    if (next === undefined) return;
    await sql("INSERT INTO identity.accounts (account_id, status, created_at, updated_at, activated_at) VALUES ($1, 'ACTIVE', now(), now(), now())", [next]);
    await sql("INSERT INTO identity.account_email_claims VALUES ($1, 'new@example.test', $2, 'CURRENT', now(), NULL, now())", [KEY, next]);
  };

  it("returns the new holder when the address moved during the wait, and holds its lock", async () => {
    await api().register();
    const next = randomUUID();
    const work = async (tx: Transaction) => {
      const holder = await tx.accounts.lockByEmail(KEY);
      const session = await db.session();
      await expect(session.query("SELECT 1 FROM identity.accounts WHERE account_id = $1 FOR UPDATE NOWAIT", [next])).rejects.toMatchObject({ code: "55P03" });
      return holder;
    };
    expect(await whileLocked(() => unit().run(work), (sql) => move(sql, next))).toMatchObject({ accountId: next, status: "ACTIVE", email: { original: "new@example.test" }, pendingUntil: null });
  });

  it("returns nothing when the address became free", async () => {
    await api().register();
    expect(await whileLocked(() => unit().run((tx) => tx.accounts.lockByEmail(KEY)), (sql) => move(sql, undefined))).toBeUndefined();
  });

  it("returns what the account is after the wait", async () => {
    await api().register();
    const [row] = await db.query<{ account_id: string }>("SELECT account_id FROM identity.accounts");
    expect(await whileLocked(() => unit().run((tx) => tx.accounts.lock(row?.account_id ?? "")), async (sql) => { await sql("UPDATE identity.accounts SET security_version = 7"); }))
      .toMatchObject({ securityVersion: 7 });
  });
});

describe("activation", () => {
  const release = () => { const gate: { open?: () => void } = {}; return { wait: new Promise<void>((done) => { gate.open = done; }), open: () => gate.open?.() }; };

  it("happens once for many simultaneous confirmations of one link", async () => {
    await api().register();
    const secret = api().secret();
    const results = await times(20, (i) => api(i).confirm(PASSWORD, secret));
    expect(results.filter((r) => r.ok)).toHaveLength(1);
    expect(results.filter((r) => !r.ok)).toEqual(Array(19).fill(INVALID));
    expect(await statuses()).toEqual(["ACTIVE"]);
    expect(await count("SELECT 1 FROM identity.security_events WHERE event_type = 'ACCOUNT_ACTIVATED'")).toBe(1);
  });

  it("compares at most five passwords per proof, however many arrive together", async () => {
    await api().register();
    const secret = api().secret();
    const results = await times(30, (i) => api(i).confirm("wrong password here", secret));
    expect(results.filter((r) => !r.ok && r.error.code === "AUTHENTICATION_FAILED")).toHaveLength(5);
    expect(await db.query("SELECT attempt_count FROM identity.security_action_tokens")).toEqual([{ attempt_count: 5 }]);
    expect(await api().confirm(PASSWORD, secret)).toEqual(INVALID);
  });

  it("judges at most five codes per proof, however many arrive together", async () => {
    const coded = [await createApi(db.replica(), { ...codeMode, ...many }), await createApi(db.replica(), { ...codeMode, ...many })];
    await coded[0]?.register();
    const right = coded[0]?.secret() ?? "";
    await times(30, (i) => (coded[i % 2] as Api).confirmCode(PASSWORD, right === "000000" ? "000001" : "000000"));
    expect(await db.query("SELECT attempt_count FROM identity.security_action_tokens")).toEqual([{ attempt_count: 5 }]);
    expect(await count("SELECT 1 FROM identity.security_events WHERE metadata->>'reason' = 'WRONG_CODE'")).toBe(5);
    expect(await coded[0]?.confirmCode(PASSWORD, right)).toEqual(INVALID);
  });

  it("fails when a resend replaces the proof while the password is checked", async () => {
    await api().register();
    await clearLimits(db);
    const gate = release();
    api().hashing = () => gate.wait;
    const confirmation = api().confirm();
    while (await count("SELECT 1 FROM identity.security_action_tokens WHERE attempt_count = 1") === 0) await sleep(10);
    await api(1).resend();
    gate.open();
    expect(await confirmation).toEqual(INVALID);
    expect(await statuses()).toEqual(["PENDING_VERIFICATION"]);
    expect(await api(1).confirm(PASSWORD, secretOf())).toEqual(DONE);
  });

  it.each(["security_action_tokens", "account_email_claims"])("fails when %s ends while it waits for the lock", async (table) => {
    await api().register();
    const gate = release();
    api().hashing = () => gate.wait;
    const confirmation = api().confirm();
    while (await count("SELECT 1 FROM identity.security_action_tokens WHERE attempt_count = 1") === 0) await sleep(10);
    await db.query(`UPDATE identity.${table} SET expires_at = clock_timestamp() + interval '600 milliseconds'`);
    await whileLocked(() => { gate.open(); return confirmation; }, () => sleep(700));
    expect(await confirmation).toEqual(INVALID);
    expect(await statuses()).toEqual(["PENDING_VERIFICATION"]);
  });

  it("lets either the original password or a restart win, never a mixture", async () => {
    for (let round = 0; round < 5; round++) {
      await clear(db);
      await api().register(EMAIL, "chosen by a stranger");
      const secret = api().secret();
      const [confirmed, restarted] = await Promise.all([api().confirm("chosen by a stranger", secret), api(1).restart("the owner has chosen this", secret)]);
      expect([confirmed.ok, restarted.ok].filter(Boolean)).toHaveLength(1);
      const [credential] = await db.query<{ revision: number }>("SELECT revision FROM identity.password_credentials");
      expect(credential?.revision).toBe(restarted.ok ? 2 : 1);
      const reasons = await count("SELECT 1 FROM identity.security_events WHERE metadata->>'reason' = 'REGISTRATION_RESTARTED'");
      expect(reasons).toBe(restarted.ok ? 1 : 0);
    }
  });

  it("survives a mixture of everything without a second account or a forgotten message", async () => {
    await api().register();
    for (let round = 0; round < 5; round++) {
      await clearLimits(db);
      const secret = secretOf();
      const results = await Promise.all([api().register(), api(1).resend(), api().confirm("wrong password here", secret), api(1).restart("a new password of the owner", secret), api().resend()]);
      for (const result of results) expect([DONE, INVALID, FAILED]).toContainEqual(result);
      expect(await count("SELECT 1 FROM identity.accounts WHERE status <> 'DELETED'")).toBe(1);
    }
    // An open message always belongs to an open proof.
    expect(await count("SELECT 1 FROM identity.outbox_messages m LEFT JOIN identity.security_action_tokens t ON t.token_id = m.correlation_id AND t.consumed_at IS NULL AND t.invalidated_at IS NULL WHERE m.type = 'EMAIL_VERIFICATION' AND m.status = 'PENDING' AND t.token_id IS NULL")).toBe(0);
  });
});

describe("giving back attempts", () => {
  it("never goes below zero and ignores used proofs", async () => {
    await api().register();
    const [row] = await db.query<{ token_id: string }>("UPDATE identity.security_action_tokens SET attempt_count = 3 RETURNING token_id");
    const id = row?.token_id ?? "";
    const { unitOfWork } = db.replica();
    await times(10, () => unitOfWork.run((tx) => tx.proofs.giveBackAttempt(id)));
    expect(await db.query("SELECT attempt_count FROM identity.security_action_tokens")).toEqual([{ attempt_count: 0 }]);
    await db.query("UPDATE identity.security_action_tokens SET attempt_count = 2, consumed_at = now()");
    await unitOfWork.run((tx) => tx.proofs.giveBackAttempt(id));
    expect(await db.query("SELECT attempt_count FROM identity.security_action_tokens")).toEqual([{ attempt_count: 2 }]);
  });
  it("counts every simultaneous change", async () => {
    await api().register();
    const [row] = await db.query<{ token_id: string }>("UPDATE identity.security_action_tokens SET attempt_count = 10, max_attempts = 20 RETURNING token_id");
    const id = row?.token_id ?? "";
    const { unitOfWork } = db.replica();
    await times(16, (i) => unitOfWork.run((tx) => (i % 2 ? tx.proofs.giveBackAttempt(id) : tx.proofs.addAttempt(id))));
    expect(await db.query("SELECT attempt_count FROM identity.security_action_tokens")).toEqual([{ attempt_count: 10 }]);
  });
});

describe("isolation", () => {
  it("is read committed, whatever the database defaults to", async () => {
    await api().register(EMAIL, "chosen by a stranger");
    await db.query("UPDATE identity.account_email_claims SET expires_at = now() - interval '1 second'");
    await clearLimits(db);
    await db.query(`ALTER DATABASE ${db.name} SET default_transaction_isolation = 'repeatable read'`);
    try {
      const client = connect({ connectionString: db.url("runtime") });
      expect(await inTransaction(client, (tx) => tx.$queryRaw`SHOW transaction_isolation`)).toEqual([{ transaction_isolation: "read committed" }]);
      await client.$disconnect();
      const strict = await createApi(db.replica(), { ...linkMode, ...many });
      expect(await db.query("SHOW default_transaction_isolation", [], "runtime")).toEqual([{ default_transaction_isolation: "repeatable read" }]);
      expect(await whileLocked(() => times(5, () => strict.register()), () => Promise.resolve(), 5)).toEqual(Array(5).fill(DONE));
      expect(await statuses()).toEqual(["DELETED", "PENDING_VERIFICATION"]);
    } finally {
      await db.query(`ALTER DATABASE ${db.name} RESET default_transaction_isolation`);
    }
  });
});

describe("retries", () => {
  const create = (tx: Transaction, accountId: string, normalized: string) => tx.now().then((now) => tx.accounts.createPending({
    accountId, email: { original: normalized.toLowerCase(), normalized } as never, passwordHash: `${HASH}$x`, now, pendingUntil: new Date(now.getTime() + 60_000) }));

  it("repeats the work after a deadlock", async () => {
    const { unitOfWork } = db.replica();
    const [a, b] = [randomUUID(), randomUUID()];
    await unitOfWork.run(async (tx) => { await create(tx, a, "A@EXAMPLE.TEST"); await create(tx, b, "B@EXAMPLE.TEST"); });
    let runs = 0;
    const both = (first: string, second: string) => unitOfWork.run(async (tx) => {
      runs++;
      await tx.accounts.lock(first);
      await sleep(100);
      return (await tx.accounts.lock(second))?.accountId;
    });
    expect(await Promise.all([both(a, b), both(b, a)])).toEqual([b, a]);
    expect(runs).toBeGreaterThan(2);
  });

  it("gives up after three lock timeouts and has changed nothing", async () => {
    await api().register();
    const session = await db.session();
    await session.query("SELECT 1 FROM identity.accounts FOR UPDATE");
    await clearLimits(db);
    const started = Date.now();
    await expect(api().resend()).rejects.toMatchObject({ name: "IdentityUnavailableError", reason: "CONTENTION" });
    expect(Date.now() - started).toBeGreaterThan(8500);
    expect(await count("SELECT 1 FROM identity.outbox_messages")).toBe(1);
  });

  it("reports a claimed address as such", async () => {
    const { unitOfWork } = db.replica();
    await unitOfWork.run((tx) => create(tx, randomUUID(), "A@EXAMPLE.TEST"));
    await expect(unitOfWork.run((tx) => create(tx, randomUUID(), "A@EXAMPLE.TEST"))).rejects.toMatchObject({ name: "EmailClaimConflictError" });
    expect(await count("SELECT 1 FROM identity.accounts")).toBe(1);
  });
  it("causes no database error for a claimed address, because PostgreSQL would log the address with it", async () => {
    const { unitOfWork } = db.replica();
    await unitOfWork.run((tx) => create(tx, randomUUID(), "A@EXAMPLE.TEST"));
    await expect(unitOfWork.run(async (tx) => {
      await expect(create(tx, randomUUID(), "A@EXAMPLE.TEST")).rejects.toMatchObject({ name: "EmailClaimConflictError" });
      // After any error PostgreSQL refuses every further statement of the transaction.
      await tx.now();
      throw new RangeError("still usable");
    })).rejects.toThrow("still usable");
  });
});

it("reads a time that is never ahead of the database", async () => {
  const { unitOfWork } = db.replica();
  await unitOfWork.run(async (tx) => {
    const first = await tx.now();
    await sleep(20);
    expect((await tx.now()).getTime()).toBeGreaterThanOrEqual(first.getTime() + 19);
  });
});
