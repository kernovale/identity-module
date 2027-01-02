import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import pg from "pg";
import { assertPolicy, backoffMs, claim, connectionOptions, finish, maySend, OutboxWorker, PermanentDeliveryError, release, sweep } from "../src/outbox.ts";
import { registerPending, resend } from "../src/registration.ts";
import { cipher, createFixture, policy, sleep, until, type Fixture } from "./support.ts";

let f: Fixture;
let n = 0;
beforeAll(async () => { f = await createFixture(); });
afterAll(() => f.close());
beforeEach(async () => { await f.test.query("admin", "DELETE FROM identity.outbox_messages"); });
const add = () => registerPending(f.db, cipher, `w${String(n++)}@example.test`);
const expireLease = (id: string) => f.test.query("admin", "UPDATE identity.outbox_messages SET lease_until = now() - interval '1 ms' WHERE message_id = $1", [id]);
const makeDue = (id: string) => f.test.query("admin", "UPDATE identity.outbox_messages SET next_attempt_at = now() WHERE message_id = $1", [id]);
/** Uses the clock of the database, which may differ from ours. */
const expireIn = (id: string, ms: number) => f.test.query("admin", "UPDATE identity.outbox_messages SET expires_at = now() + $2::int * interval '1 ms' WHERE message_id = $1", [id, ms]);
const ok = () => Promise.resolve();

describe("claims", () => {
  it("gives each message to one of four concurrent workers", async () => {
    const ids = (await Promise.all(Array.from({ length: 80 }, () => add()))).map((m) => m.messageId);
    const sent: string[] = [];
    const workers = Array.from({ length: 4 }, () => new OutboxWorker(f.client(), cipher, async (m) => { await sleep(5); sent.push(m.messageId); }, policy));
    for (const worker of workers) worker.start();
    await until(() => sent.length >= ids.length);
    await Promise.all(workers.map((w) => w.stop()));
    expect([...sent].sort()).toEqual([...ids].sort());
    const { rows } = await f.test.query("admin", "SELECT DISTINCT status, attempt_count FROM identity.outbox_messages");
    expect(rows).toEqual([{ status: "DELIVERED", attempt_count: 1 }]);
  });

  it("never overlaps when many claims run at the same moment", async () => {
    await Promise.all(Array.from({ length: 30 }, () => add()));
    const claimed = (await Promise.all(Array.from({ length: 10 }, () => claim(f.db, policy, 5)))).flat().map((m) => m.message_id);
    expect(new Set(claimed).size).toBe(claimed.length);
    expect(claimed.length).toBeGreaterThan(0);
  });

  it("works when the database defaults to repeatable read", async () => {
    await Promise.all(Array.from({ length: 20 }, () => add()));
    const strict = f.client("-c default_transaction_isolation=repeatable\\ read");
    const claimed = (await Promise.all(Array.from({ length: 10 }, () => claim(strict, policy, 2)))).flat().map((m) => m.message_id);
    expect(claimed.length).toBeGreaterThan(0);
    expect(new Set(claimed).size).toBe(claimed.length);
  });

  it("does not wait for a message another transaction has locked", async () => {
    const [locked, free] = [await add(), await add()];
    await f.db.$transaction(async (tx) => {
      await tx.$queryRaw`SELECT 1 FROM identity.outbox_messages WHERE message_id = ${locked.messageId}::uuid FOR UPDATE`;
      expect((await claim(f.client(), policy)).map((m) => m.message_id)).toEqual([free.messageId]);
    });
  });
});

describe("selection", () => {
  const set = (id: string, change: string) => f.test.query("admin", `UPDATE identity.outbox_messages SET ${change} WHERE message_id = $1`, [id]);

  it("never claims an expired or exhausted message, even when the sweep missed it", async () => {
    await set((await add()).messageId, "expires_at = now()");
    await set((await add()).messageId, `attempt_count = ${String(policy.maxAttempts)}`);
    expect(await claim(f.db, policy)).toEqual([]);
  });

  it("takes the message that has waited longest first", async () => {
    const [newer, older] = [await add(), await add()];
    await set(older.messageId, "next_attempt_at = now() - interval '1 minute'");
    expect((await claim(f.db, policy, 1)).map((m) => m.message_id)).toEqual([older.messageId]);
    expect((await claim(f.db, policy, 1)).map((m) => m.message_id)).toEqual([newer.messageId]);
  });

  it("sweeps in limited batches and skips locked rows", async () => {
    const ids = [await add(), await add(), await add(), await add()].map((m) => m.messageId);
    for (const id of ids) await set(id, "expires_at = now()");
    expect(await sweep(f.db, policy, 2)).toBe(2);
    await f.db.$transaction(async (tx) => {
      await tx.$queryRaw`SELECT 1 FROM identity.outbox_messages WHERE message_id = ANY(${ids}::uuid[]) AND status = 'PENDING' ORDER BY message_id LIMIT 1 FOR UPDATE`;
      expect(await sweep(f.client(), policy)).toBe(1);
    });
  });
});

describe("a session that stalls inside a transaction", () => {
  it("is limited by the proposed connection settings", async () => {
    const show = async (name: string) => (await f.db.$queryRaw<{ value: string }[]>`SELECT current_setting(${name}) AS value`)[0]?.value;
    expect([await show("idle_in_transaction_session_timeout"), await show("lock_timeout"), await show("tcp_keepalives_idle")]).toEqual(["5s", "3s", "30"]);
  });

  /** Claims without committing and then does nothing, like a paused host. */
  const stall = async (id: string, idleMs: number) => {
    const session = new pg.Client({ connectionString: f.test.url("runtime"), options: connectionOptions(idleMs) });
    session.on("error", () => undefined); // PostgreSQL ends it.
    await session.connect();
    await session.query("BEGIN");
    await session.query(`UPDATE identity.outbox_messages SET status = 'LEASED', claim_token = gen_random_uuid(), lease_until = now(), attempt_count = 1 WHERE message_id = $1`, [id]);
    return session;
  };

  it("loses its locks to the idle timeout, and the message is delivered", async () => {
    const { messageId } = await add();
    const session = await stall(messageId, 400);
    try {
      const worker = new OutboxWorker(f.db, cipher, ok, policy);
      expect(await worker.runOnce()).toEqual([]); // The lease cannot help: the row is locked.
      await until(async () => (await worker.runOnce()).includes("DELIVERED"), 3000);
    } finally {
      await session.end().catch(() => undefined);
    }
  });

  it("does not block an account operation for longer than the lock timeout", async () => {
    const issued = await add();
    const session = await stall(issued.messageId, 10_000);
    const api = f.client("-c lock_timeout=300");
    const started = Date.now();
    await expect(resend(api, cipher, issued.accountId, "blocked@example.test")).rejects.toMatchObject({ code: "P2010" });
    expect(Date.now() - started).toBeLessThan(2000);
    await session.end();
    await resend(api, cipher, issued.accountId, "blocked@example.test");
  });
});

describe("fencing", () => {
  it("rejects every write of a stale worker after another one took over", async () => {
    const { messageId } = await add();
    const [stale] = await claim(f.db, policy);
    await expireLease(messageId);
    const [current] = await claim(f.db, policy);
    expect(current?.claim_token).not.toBe(stale?.claim_token);
    expect(await maySend(f.db, policy, stale!)).toBe(false);
    expect(await finish(f.db, stale!, "DELIVERED")).toBe(false);
    expect(await finish(f.db, stale!, "FAILED", "REJECTED")).toBe(false);
    expect(await release(f.db, stale!, 1, "DELIVERY_FAILED")).toBe(false);
    expect(await f.row(messageId)).toMatchObject({ status: "LEASED", claim_token: current?.claim_token });
    expect(await finish(f.db, current!, "DELIVERED")).toBe(true);
  });

  it("does not touch a finished message again", async () => {
    await add();
    const [held] = await claim(f.db, policy);
    expect(await finish(f.db, held!, "DELIVERED")).toBe(true);
    expect(await finish(f.db, held!, "FAILED", "REJECTED")).toBe(false);
    expect(await f.row(held!.message_id)).toMatchObject({ status: "DELIVERED", claim_token: null, payload_ciphertext: null, payload_key_id: null });
  });

  it("accepts a late success while nobody else has claimed the message, which avoids a duplicate", async () => {
    const { messageId } = await add();
    const [held] = await claim(f.db, policy);
    await expireLease(messageId);
    expect(await finish(f.db, held!, "DELIVERED")).toBe(true);
  });

  it("does not send when too little of the lease is left", async () => {
    const { messageId } = await add();
    const [held] = await claim(f.db, policy);
    await f.test.query("admin", "UPDATE identity.outbox_messages SET lease_until = now() + interval '400 ms' WHERE message_id = $1", [messageId]);
    expect(await maySend(f.db, policy, held!)).toBe(false);
  });
});

describe("retries", () => {
  it("backs off, then gives up after the allowed attempts", async () => {
    const { messageId } = await add();
    let calls = 0;
    const worker = new OutboxWorker(f.db, cipher, () => { calls++; return Promise.reject(new Error("550 secret-person@example.test")); }, policy);
    for (let i = 1; i <= policy.maxAttempts; i++) {
      expect(await worker.runOnce()).toEqual(["RETRY"]);
      const row = await f.row(messageId);
      expect(row).toMatchObject({ status: "PENDING", attempt_count: i, last_error: "DELIVERY_FAILED" });
      expect(await worker.runOnce()).toEqual([]); // Not due yet, or no attempts left.
      if (i < policy.maxAttempts) await makeDue(messageId);
    }
    expect(calls).toBe(policy.maxAttempts);
    expect(await f.row(messageId)).toMatchObject({ status: "FAILED", last_error: "ATTEMPTS_EXHAUSTED", payload_ciphertext: null });
  });

  it("recovers by itself when the provider does", async () => {
    await add();
    let calls = 0;
    const worker = new OutboxWorker(f.db, cipher, () => (++calls < 3 ? Promise.reject(new Error("down")) : ok()), policy);
    worker.start();
    await until(async () => (await f.test.query("admin", "SELECT 1 FROM identity.outbox_messages WHERE status = 'DELIVERED' AND attempt_count = 3")).rowCount === 1);
    await worker.stop();
  });

  it("does not repeat a permanent refusal", async () => {
    const { messageId } = await add();
    expect(await new OutboxWorker(f.db, cipher, () => Promise.reject(new PermanentDeliveryError("x")), policy).runOnce()).toEqual(["FAILED"]);
    expect(await f.row(messageId)).toMatchObject({ status: "FAILED", last_error: "REJECTED", attempt_count: 1, payload_ciphertext: null });
  });

  it("ends a delivery that hangs, even when the adapter ignores the signal", async () => {
    await add();
    const started = Date.now();
    expect(await new OutboxWorker(f.db, cipher, () => new Promise(() => undefined), policy).runOnce()).toEqual(["RETRY"]);
    expect(Date.now() - started).toBeLessThan(policy.leaseMs);
  });

  it("tells the adapter to abort", async () => {
    await add();
    let signal: AbortSignal | undefined;
    await new OutboxWorker(f.db, cipher, (_, given) => { signal = given; return new Promise(() => undefined); }, policy).runOnce();
    expect(signal?.aborted).toBe(true);
  });

  it("can send as many copies as there are attempts when a provider accepts but answers too late", async () => {
    const { messageId } = await add();
    let copies = 0;
    const worker = new OutboxWorker(f.db, cipher, () => { copies++; return new Promise(() => undefined); }, policy);
    for (let i = 0; i < policy.maxAttempts + 1; i++) { await worker.runOnce(); await makeDue(messageId); }
    expect(copies).toBe(policy.maxAttempts);
  });

  it("repeats a failed result write instead of sending again", async () => {
    await add();
    let transactions = 0;
    let sends = 0;
    // The worker's transactions are: sweep, claim, last check, result.
    const flaky = new Proxy(f.db, { get(target, name) {
      if (name !== "$transaction") return Reflect.get(target, name) as unknown;
      return async (...args: Parameters<typeof target.$transaction>) => {
        if (++transactions === 4) throw new Error("Connection terminated");
        return target.$transaction(...args);
      };
    } });
    expect(await new OutboxWorker(flaky, cipher, () => { sends++; return Promise.resolve(); }, policy).runOnce()).toEqual(["DELIVERED"]);
    expect(sends).toBe(1);
  });

  it("stores only fixed error codes", async () => {
    await add();
    const [held] = await claim(f.db, policy);
    await expect(release(f.db, held!, 1, "550 someone@example.test rejected")).rejects.toThrow();
  });

  it("keeps the delay within its limits", () => {
    for (const attempt of [1, 2, 3, 10, 1000]) {
      const full = Math.min(policy.backoffCapMs, policy.backoffBaseMs * 2 ** (attempt - 1));
      expect(backoffMs(policy, attempt, () => 0)).toBe(full / 2);
      expect(backoffMs(policy, attempt, (max) => max - 1)).toBe(full);
    }
  });

  it.each([["leaseMs", 999], ["concurrency", 0], ["concurrency", 51], ["maxAttempts", 0], ["maxAttempts", Infinity], ["deliveryTimeoutMs", 1.5], ["backoffCapMs", 1], ["backoffCapMs", 86_400_001], ["pollMs", 0], ["pollMs", 60_001], ["leaseMs", 600_001], ["deliveryTimeoutMs", 60_001]])("refuses the unsafe policy %s=%s", (name, value) => {
    expect(() => { assertPolicy({ ...policy, [name]: value }); }).toThrow(RangeError);
  });
});

describe("expiry", () => {
  it("never sends an expired message and removes its payload", async () => {
    const { messageId } = await add();
    await expireIn(messageId, 0);
    expect(await new OutboxWorker(f.db, cipher, () => Promise.reject(new Error("must not send")), policy).runOnce()).toEqual([]);
    expect(await f.row(messageId)).toMatchObject({ status: "EXPIRED", attempt_count: 0, payload_ciphertext: null });
  });

  it("does not send a message that expires between claim and delivery", async () => {
    const { messageId } = await add();
    const [held] = await claim(f.db, policy);
    expect(await maySend(f.db, policy, held!)).toBe(true);
    await expireIn(messageId, 0);
    expect(await maySend(f.db, policy, held!)).toBe(false);
  });

  it("leaves a message alone while a worker still holds it", async () => {
    const { messageId } = await add();
    const [held] = await claim(f.db, policy);
    await expireIn(messageId, 0);
    expect(await sweep(f.db, policy)).toBe(0);
    expect(await finish(f.db, held!, "DELIVERED")).toBe(true);
    expect(await f.row(messageId)).toMatchObject({ status: "DELIVERED" });
  });
});

describe("no transaction around the network", () => {
  it("holds neither a transaction nor a row lock while a delivery is running", async () => {
    const { messageId } = await add();
    let arrived = false;
    let finishDelivery = () => undefined as void;
    const client = f.client("-c application_name=sender");
    const run = new OutboxWorker(client, cipher, () => new Promise((done) => { arrived = true; finishDelivery = done; }), policy).runOnce();
    await until(() => arrived);
    const { rows } = await f.test.query("admin", "SELECT count(*)::int AS open FROM pg_stat_activity WHERE application_name = 'sender' AND xact_start IS NOT NULL");
    expect(rows).toEqual([{ open: 0 }]);
    await f.test.query("admin", "SELECT 1 FROM identity.outbox_messages WHERE message_id = $1 FOR UPDATE NOWAIT", [messageId]);
    finishDelivery();
    expect(await run).toEqual(["DELIVERED"]);
  });
});

describe("observer", () => {
  it("hears every outcome, and its own failure stops nothing", async () => {
    const seen: string[] = [];
    // Fails once with an exception and once with a rejected promise. Vitest reports an unhandled one.
    const observe = (event: { code: string }) => {
      seen.push(event.code);
      if (seen.length === 1) throw new Error("observer");
      return Promise.reject(new Error("observer"));
    };
    const worker = new OutboxWorker(f.db, cipher, ok, policy, observe);
    worker.start();
    await add();
    await until(() => seen.length === 1);
    await add();
    await until(() => seen.length === 2);
    await worker.stop();
    expect(seen).toEqual(["DELIVERED", "DELIVERED"]);
  });
});

describe("lifecycle", () => {
  it("does nothing before start, and stop waits for the delivery in progress", async () => {
    const [first] = [await add()];
    let arrived = false;
    let finished = false;
    const worker = new OutboxWorker(f.db, cipher, async () => { arrived = true; await sleep(150); finished = true; }, policy);
    await sleep(60);
    expect(arrived).toBe(false);
    worker.start();
    expect(() => { worker.start(); }).toThrow("already started");
    await until(() => arrived);
    const later = await add();
    await worker.stop();
    expect(finished).toBe(true);
    expect(await f.row(first.messageId)).toMatchObject({ status: "DELIVERED" });
    expect(await f.row(later.messageId)).toMatchObject({ status: "PENDING", attempt_count: 0 });
    await worker.stop();
  });
});
