import { createCipheriv, randomBytes, randomUUID } from "node:crypto";
import { setTimeout as sleep } from "node:timers/promises";
import { IdentityUnavailableError, type OutboxQueue } from "../../packages/identity-core/dist/index.js";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { createMailWorker } from "../../packages/identity-node/src/index.js";
import { CONTEXT, encode } from "../../packages/identity-node/src/encoding.js";
import { backoffMs } from "../../packages/identity-node/src/worker.js";
import { newKey } from "../../packages/identity-node/test/support.js";
import type { IdentityPersistence } from "../../packages/identity-prisma/src/index.js";
import { clear, createDatabase, type TestDatabase } from "../../packages/identity-prisma/test/support.js";
import { due, endLeases, enqueue, fail, LINK, refuse, row, rows, settings, startWorker, TestSender, to } from "./support.js";

let db: TestDatabase;
let api: IdentityPersistence;
const key = newKey("o1");
const keys = [key];
beforeAll(async () => { db = await createDatabase(); api = db.replica(); });
afterEach(async () => { await clear(db); });
afterAll(async () => { await db.close(); });

/** The real queue, with some calls replaced. */
const queueWith = (changes: Partial<OutboxQueue>): OutboxQueue => ({ ...api.outbox, ...changes });
const RULE = { limit: 1, leaseMs: 2000, maxAttempts: 3 };
const ENDED = { payload_ciphertext: null, payload_key_id: null, payload_nonce: null, payload_tag: null, claim_token: null, lease_until: null };

describe("delivery", () => {
  it("sends the content and removes it", async () => {
    const id = await enqueue(api, keys);
    const { worker, sender, events } = await startWorker(api.outbox, keys);
    expect(await worker.runOnce()).toEqual(["DELIVERED"]);
    expect(sender.sent).toMatchObject([{ messageId: id, content: { type: "EMAIL_VERIFICATION", to: "owner@example.test", link: LINK } }]);
    expect(await row(db, id)).toMatchObject({ status: "DELIVERED", attempt_count: 1, last_error: null, ...ENDED });
    expect(events).toEqual([{ code: "DELIVERED", messageId: id }]);
    expect(await worker.runOnce()).toEqual([]);
  });
  it("ends a discarded message without sending, under its own code", async () => {
    const id = await enqueue(api, keys, { type: "DISCARDED" });
    const { worker, sender } = await startWorker(api.outbox, keys);
    expect(await worker.runOnce()).toEqual(["DISCARDED"]);
    expect(sender.sent).toEqual([]);
    expect(await row(db, id)).toMatchObject({ status: "DELIVERED", ...ENDED });
  });
  it("sends each message once with four workers in parallel", async () => {
    await Promise.all(Array.from({ length: 60 }, (_, i) => enqueue(api, keys, to(`user${String(i)}@example.test`))));
    const workers = await Promise.all([1, 2, 3, 4].map(() => startWorker(db.replica().outbox, keys)));
    for (const { sender } of workers) sender.answer = () => sleep(5);
    await Promise.all(workers.map(async ({ worker }) => { while ((await worker.runOnce()).length > 0); }));
    const all = workers.flatMap(({ sender }) => sender.recipients);
    expect([all.length, new Set(all).size]).toEqual([60, 60]);
    expect(new Set((await rows(db)).map(({ status }) => status))).toEqual(new Set(["DELIVERED"]));
  });
  it("does not wait for a row that somebody else has locked", async () => {
    const [locked, free] = [await enqueue(api, keys), await enqueue(api, keys)];
    const session = await db.session();
    await session.query("SELECT 1 FROM identity.outbox_messages WHERE message_id = $1 FOR UPDATE", [locked]);
    const { worker, sender } = await startWorker(api.outbox, keys);
    await worker.runOnce();
    expect(sender.sent.map(({ messageId }) => messageId)).toEqual([free]);
  });
  it("has no transaction open while it sends", async () => {
    await enqueue(api, keys);
    const { worker, sender } = await startWorker(api.outbox, keys);
    let open: unknown;
    sender.answer = async () => { open = await db.query("SELECT state FROM pg_stat_activity WHERE datname = current_database() AND xact_start IS NOT NULL AND pid <> pg_backend_pid()"); };
    await worker.runOnce();
    expect(open).toEqual([]);
  });
});

describe("failures of the provider", () => {
  it("tries again later, with growing and random pauses, until no attempt is left", async () => {
    const id = await enqueue(api, keys);
    const { worker, sender, events } = await startWorker(api.outbox, keys);
    sender.answer = fail;
    for (const [attempt, least, most] of [[1, 500, 1000], [2, 1000, 2000], [3, 2000, 4000]] as const) {
      expect(await worker.runOnce()).toEqual(["RETRY"]);
      const after = await row(db, id);
      expect(after).toMatchObject({ status: "PENDING", attempt_count: attempt, last_error: "DELIVERY_FAILED", claim_token: null });
      expect(after.wait_ms).toBeGreaterThan(least - 400);
      expect(after.wait_ms).toBeLessThanOrEqual(most);
      expect(await worker.runOnce()).toEqual([]);
      await due(db);
    }
    await worker.runOnce();
    expect(await row(db, id)).toMatchObject({ status: "FAILED", last_error: "ATTEMPTS_EXHAUSTED", ...ENDED });
    expect(sender.sent).toHaveLength(3);
    expect(events.map(({ code }) => code)).toEqual(["RETRY", "RETRY", "RETRY", "FAILED"]);
    // The text of the error had the address.
    expect(JSON.stringify(events) + JSON.stringify(await rows(db))).not.toContain("owner@");
  });
  it("keeps every pause inside its limits", () => {
    const { outbox } = settings({ backoffCapMs: 4000 });
    for (const [attempt, full] of [[1, 1000], [2, 2000], [3, 4000], [4, 4000], [100, 4000]] as const) {
      const all = Array.from({ length: 300 }, () => backoffMs(outbox, attempt));
      expect(Math.min(...all)).toBeGreaterThanOrEqual(full / 2);
      expect(Math.max(...all)).toBeLessThanOrEqual(full);
      expect(new Set(all).size).toBeGreaterThan(50);
    }
  });
  it("ends a message that is refused for good", async () => {
    const id = await enqueue(api, keys);
    const { worker, sender } = await startWorker(api.outbox, keys);
    sender.answer = refuse;
    expect(await worker.runOnce()).toEqual(["FAILED"]);
    expect(await row(db, id)).toMatchObject({ status: "FAILED", last_error: "REJECTED", ...ENDED });
  });
  it("stops waiting for a provider that hangs and ignores the signal", async () => {
    const [id] = [await enqueue(api, keys), await enqueue(api, keys)];
    const { worker, sender } = await startWorker(api.outbox, keys);
    let aborted = false;
    sender.answer = ({ messageId }, signal) => (messageId === id ? new Promise(() => { signal.addEventListener("abort", () => { aborted = true; }); }) : Promise.resolve());
    const started = performance.now();
    expect([...await worker.runOnce()].sort()).toEqual(["DELIVERED", "RETRY"]);
    expect(performance.now() - started).toBeLessThan(1900);
    expect(aborted).toBe(true);
  });
});

describe("the end of a message", () => {
  it("expires it, also when a worker died with it", async () => {
    const [waiting, held] = [await enqueue(api, keys), await enqueue(api, keys)];
    await db.query("UPDATE identity.outbox_messages SET status = 'LEASED', claim_token = $2, lease_until = statement_timestamp() - interval '1 second' WHERE message_id = $1", [held, randomUUID()]);
    await db.query("UPDATE identity.outbox_messages SET created_at = created_at - interval '2 hours', expires_at = statement_timestamp()");
    const { worker, sender, events } = await startWorker(api.outbox, keys);
    expect(await worker.runOnce()).toEqual([]);
    expect(new Set(events)).toEqual(new Set([waiting, held].map((messageId) => ({ code: "EXPIRED", messageId }))));
    for (const id of [waiting, held]) expect(await row(db, id)).toMatchObject({ status: "EXPIRED", ...ENDED });
    expect(sender.sent).toEqual([]);
  });
  it("leaves the last attempt of a working worker alone", async () => {
    const id = await enqueue(api, keys);
    const { worker, sender } = await startWorker(api.outbox, keys, { outbox: { maxAttempts: 1 } });
    sender.answer = async () => { expect(await api.outbox.sweep(1)).toEqual([]); };
    expect(await worker.runOnce()).toEqual(["DELIVERED"]);
    expect((await row(db, id)).status).toBe("DELIVERED");
  });
  it("takes the messages that have waited longest first", async () => {
    const ids = [await enqueue(api, keys), await enqueue(api, keys), await enqueue(api, keys)];
    await db.query("UPDATE identity.outbox_messages SET next_attempt_at = next_attempt_at - interval '1 hour' WHERE message_id = $1", [ids[1]]);
    const order: (string | undefined)[] = [];
    for (let i = 0; i < 3; i++) order.push((await api.outbox.claim(RULE, []))[0]?.messageId);
    expect(order).toEqual([ids[1], ids[0], ids[2]]);
  });
  it("cleans up at most 100 at a time", async () => {
    await enqueue(api, keys);
    await db.query(`INSERT INTO identity.outbox_messages (message_id, type, payload_ciphertext, payload_key_id, payload_nonce, payload_tag, status, next_attempt_at, created_at, expires_at)
      SELECT gen_random_uuid(), type, payload_ciphertext, payload_key_id, payload_nonce, payload_tag, status, next_attempt_at, created_at, expires_at FROM identity.outbox_messages, generate_series(1, 149)`);
    await db.query("UPDATE identity.outbox_messages SET created_at = created_at - interval '2 hours', expires_at = statement_timestamp()");
    await api.outbox.sweep(3);
    expect((await rows(db)).filter(({ status }) => status === "EXPIRED")).toHaveLength(100);
    await api.outbox.sweep(3);
    expect((await rows(db)).filter(({ status }) => status === "EXPIRED")).toHaveLength(150);
  });
  it.each([
    ["expired", "created_at = created_at - interval '2 hours', expires_at = statement_timestamp()"],
    ["its lease is too short for a full delivery", "lease_until = statement_timestamp() + interval '900 milliseconds'"],
    ["it was cancelled", "status = 'CANCELLED', completed_at = statement_timestamp(), lease_until = NULL, claim_token = NULL, payload_ciphertext = NULL, payload_key_id = NULL, payload_nonce = NULL, payload_tag = NULL"],
    ["another worker took it", "claim_token = gen_random_uuid()"],
  ])("does not send it when, after the claim, %s", async (_, change) => {
    await enqueue(api, keys);
    const { worker, sender } = await startWorker(queueWith({ claim: async (...rule) => {
      const batch = await api.outbox.claim(...rule);
      await db.query(`UPDATE identity.outbox_messages SET ${change}`);
      return batch;
    } }), keys);
    expect(await worker.runOnce()).toEqual(["NOT_SENT"]);
    expect(sender.sent).toEqual([]);
  });
  it("stays cancelled when the proof ends while the mail is on its way", async () => {
    const correlation = randomUUID();
    const id = await enqueue(api, keys, to("owner@example.test"), 3_600_000, correlation);
    for (const answer of [() => Promise.resolve(), fail, refuse]) {
      await db.query("UPDATE identity.outbox_messages SET status = 'PENDING'").catch(() => undefined);
      const { worker, sender } = await startWorker(api.outbox, keys);
      sender.answer = async () => { await api.unitOfWork.run((tx) => tx.messages.cancel(correlation)); await answer(); };
      const other = await enqueue(api, keys, to("owner@example.test"), 3_600_000, correlation);
      const outcomes = await worker.runOnce();
      // Two are delivered at once. The first cancels both, perhaps before the second has left.
      expect(sender.sent.length).toBeGreaterThan(0);
      expect([...outcomes].sort()).toEqual(outcomes.map((_, at) => (at < sender.sent.length ? "LOST" : "NOT_SENT")));
      for (const message of [id, other]) expect(await row(db, message)).toMatchObject({ status: "CANCELLED", ...ENDED });
    }
  });
});

describe("workers that stall or crash", () => {
  it("lets another worker take over, and ignores the late result of the first", async () => {
    const id = await enqueue(api, keys);
    const [stale] = await api.outbox.claim(RULE, []);
    if (!stale) throw new Error("nothing claimed");
    const second = await startWorker(db.replica().outbox, keys);
    expect(await second.worker.runOnce()).toEqual([]);
    await endLeases(db);
    let late: unknown;
    second.sender.answer = async () => { late = [await api.outbox.maySend(stale, 0), await api.outbox.finish(stale, "FAILED", "REJECTED"), await api.outbox.release(stale, 0, "DELIVERY_FAILED", true)]; };
    expect(await second.worker.runOnce()).toEqual(["DELIVERED"]);
    expect(late).toEqual([false, false, false]);
    expect(await row(db, id)).toMatchObject({ status: "DELIVERED", attempt_count: 2 });
    expect(await api.outbox.finish(stale, "FAILED", "REJECTED")).toBe(false);
  });
  it("accepts a late result while nobody else has the message", async () => {
    const id = await enqueue(api, keys);
    const { worker, sender } = await startWorker(api.outbox, keys);
    sender.answer = async () => { await endLeases(db); };
    expect(await worker.runOnce()).toEqual(["DELIVERED"]);
    expect(await row(db, id)).toMatchObject({ status: "DELIVERED" });
  });
  it("ends a message that kills every worker", async () => {
    const id = await enqueue(api, keys);
    for (let i = 0; i < 3; i++) { expect(await api.outbox.claim(RULE, [])).toHaveLength(1); await endLeases(db); }
    const { worker, sender } = await startWorker(api.outbox, keys);
    expect(await worker.runOnce()).toEqual([]);
    expect(sender.sent).toEqual([]);
    expect(await row(db, id)).toMatchObject({ status: "FAILED", last_error: "ATTEMPTS_EXHAUSTED", ...ENDED });
  });
});

describe("failures of the database", () => {
  const outage = () => Promise.reject(new IdentityUnavailableError("DATABASE_UNAVAILABLE"));
  it("repeats the result of a sent mail instead of sending twice", async () => {
    const id = await enqueue(api, keys);
    let calls = 0;
    const { worker, sender } = await startWorker(queueWith({ finish: (...args) => (++calls < 3 ? outage() : api.outbox.finish(...args)) }), keys);
    expect(await worker.runOnce()).toEqual(["DELIVERED"]);
    expect([calls, sender.sent.length, (await row(db, id)).status]).toEqual([3, 1, "DELIVERED"]);
  });
  it("outlasts an outage of two seconds with the default limits", async () => {
    await enqueue(api, keys);
    let end = Infinity;
    const { worker, sender } = await startWorker(queueWith({ finish: (...args) => (performance.now() < end ? outage() : api.outbox.finish(...args)) }), keys, { outbox: { leaseMs: 60_000, deliveryTimeoutMs: 20_000, backoffBaseMs: 30_000, backoffCapMs: 900_000 } });
    sender.answer = () => { end = performance.now() + 2000; return Promise.resolve(); };
    expect(await worker.runOnce()).toEqual(["DELIVERED"]);
    expect(sender.sent).toHaveLength(1);
  });
  it("says so when the first try did commit but got no answer", async () => {
    const id = await enqueue(api, keys);
    let calls = 0;
    const { worker } = await startWorker(queueWith({ finish: async (...args) => { const done = await api.outbox.finish(...args); if (++calls === 1) throw new IdentityUnavailableError("OUTCOME_UNKNOWN"); return done; } }), keys);
    expect(await worker.runOnce()).toEqual(["UNRECORDED"]);
    expect((await row(db, id)).status).toBe("DELIVERED");
  });
  it("repeats a result well inside the lease, whatever the pause between attempts", async () => {
    await enqueue(api, keys);
    let calls = 0;
    const { worker } = await startWorker(queueWith({ finish: (...args) => (++calls < 3 ? outage() : api.outbox.finish(...args)) }), keys, { outbox: { backoffBaseMs: 86_400_000, backoffCapMs: 86_400_000 } });
    const started = performance.now();
    expect(await worker.runOnce()).toEqual(["DELIVERED"]);
    expect(performance.now() - started).toBeLessThan(1500);
  });
  it("leaves the message to the lease when no result can be written", async () => {
    const id = await enqueue(api, keys);
    for (const [answer, changes, code] of [[() => Promise.resolve(), { finish: outage }, "UNRECORDED"], [fail, { release: outage }, "UNRECORDED"], [refuse, { finish: () => Promise.reject(new TypeError("bug")) }, "INTERNAL_ERROR"]] as const) {
      const { worker, sender } = await startWorker(queueWith(changes), keys);
      sender.answer = answer;
      expect(await worker.runOnce()).toEqual([code]);
      expect((await row(db, id)).status).toBe("LEASED");
      await endLeases(db);
    }
  });
  it("keeps running without a database and works again when it is back", async () => {
    const id = await enqueue(api, keys);
    let down = true;
    const { worker, sender, events } = await startWorker(queueWith({ sweep: (most) => (down ? outage() : api.outbox.sweep(most)) }), keys);
    await expect(worker.runOnce()).rejects.toMatchObject({ reason: "DATABASE_UNAVAILABLE" });
    worker.start();
    await expect.poll(() => events.filter(({ code }) => code === "OUTBOX_UNAVAILABLE").length).toBeGreaterThan(1);
    down = false;
    await expect.poll(() => sender.sent.length).toBe(1);
    await worker.stop();
    expect((await row(db, id)).status).toBe("DELIVERED");
  });
  it("reports a real lost connection as an outage", async () => {
    const queue = db.replica("postgresql://nobody:nothing@127.0.0.1:1/none").outbox;
    for (const call of [queue.sweep(3), queue.claim(RULE, []), queue.claimInDoubt(RULE, ["o1"]), queue.countWaiting(["o1"])]) await expect(call).rejects.toMatchObject({ name: "IdentityUnavailableError", reason: "DATABASE_UNAVAILABLE" });
  });
});

describe("keys", () => {
  it("checks keys and mail settings before the first claim", async () => {
    const mail = Object.assign(new TestSender(), { check: () => Promise.resolve([{ path: "mail.host", reason: "MISSING" } as const]) });
    await expect(createMailWorker(settings(), { queue: api.outbox, keys: [{ ...key, check: "0".repeat(16) }], mail, checks: [{ check: () => Promise.resolve([{ path: "database", reason: "NOT_READY" } as const]) }] })).rejects.toMatchObject({
      name: "IdentityConfigurationError", problems: [{ path: "keys.outbox[0].check", reason: "INVALID" }, { path: "mail.host", reason: "MISSING" }, { path: "database", reason: "NOT_READY" }] });
  });
  it("reads messages of the previous key", async () => {
    await enqueue(api, keys);
    const { worker } = await startWorker(api.outbox, [newKey("o2"), { ...key, state: "VERIFICATION_ONLY" }]);
    expect(await worker.runOnce()).toEqual(["DELIVERED"]);
  });
  it("gives messages of an unknown key back without an attempt, sends the others, and counts what waits", async () => {
    const other = [newKey("o2")];
    const [first] = [await enqueue(api, other), await enqueue(api, other)];
    const { worker, sender, events } = await startWorker(api.outbox, keys);
    expect(await worker.runOnce()).toEqual(["KEY_UNAVAILABLE", "KEY_UNAVAILABLE"]);
    expect(await row(db, first)).toMatchObject({ status: "PENDING", attempt_count: 0, last_error: "KEY_UNAVAILABLE" });
    await due(db);
    await enqueue(api, keys);
    expect(await worker.runOnce()).toEqual(["DELIVERED"]);
    expect(events).toContainEqual({ code: "KEY_UNAVAILABLE", waiting: 2 });
    expect(sender.sent).toHaveLength(1);
    expect(await (await startWorker(api.outbox, other)).worker.runOnce()).toEqual(["DELIVERED", "DELIVERED"]);
  });
  it("loses nothing to a worker with wrong key bytes", async () => {
    const ids = await Promise.all(Array.from({ length: 8 }, () => enqueue(api, keys)));
    // Both pass the startup check: each one fits its own check value.
    const wrong = await startWorker(api.outbox, [newKey("o1")]);
    expect(new Set(await wrong.worker.runOnce())).toEqual(new Set(["PAYLOAD_UNREADABLE"]));
    await due(db);
    // It leaves the key alone for now.
    expect(await wrong.worker.runOnce()).toEqual([]);
    expect(wrong.events).toContainEqual({ code: "PAYLOAD_UNREADABLE", waiting: 8 });
    await sleep(1050);
    expect(await wrong.worker.runOnce()).toEqual(["PAYLOAD_UNREADABLE"]);
    await due(db);
    const { worker } = await startWorker(api.outbox, keys);
    while ((await worker.runOnce()).length > 0);
    for (const id of ids) expect(await row(db, id)).toMatchObject({ status: "DELIVERED", attempt_count: 1 });
  });
  const damage = (id: string) => db.query("UPDATE identity.outbox_messages SET payload_tag = decode(repeat('00', 16), 'hex') WHERE message_id = $1", [id]);
  it("does not pause a proven key because of a damaged message", async () => {
    const { worker } = await startWorker(api.outbox, keys);
    await enqueue(api, keys);
    expect(await worker.runOnce()).toEqual(["DELIVERED"]);
    await damage(await enqueue(api, keys));
    expect(await worker.runOnce()).toEqual(["PAYLOAD_UNREADABLE"]);
    await enqueue(api, keys);
    expect(await worker.runOnce()).toEqual(["DELIVERED"]);
  });
  it("pauses the key for a newer message format, also a proven key", async () => {
    const { worker } = await startWorker(api.outbox, keys);
    await enqueue(api, keys);
    expect(await worker.runOnce()).toEqual(["DELIVERED"]);
    const id = await enqueue(api, keys);
    const nonce = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", key.key, nonce).setAAD(encode(...CONTEXT, "outbox-payload", key.id, id));
    const payload = Buffer.concat([cipher.update(JSON.stringify({ v: 2 })), cipher.final()]);
    await db.query("UPDATE identity.outbox_messages SET payload_ciphertext = $2, payload_nonce = $3, payload_tag = $4 WHERE message_id = $1", [id, payload, nonce, cipher.getAuthTag()]);
    expect(await worker.runOnce()).toEqual(["PAYLOAD_UNREADABLE"]);
    await enqueue(api, keys);
    expect(await worker.runOnce()).toEqual([]);
    expect(await row(db, id)).toMatchObject({ status: "PENDING", attempt_count: 0 });
  });
  it("sends other mail while a key in doubt has nothing due", async () => {
    const newer = [newKey("o2"), { ...key, state: "VERIFICATION_ONLY" as const }];
    await damage(await enqueue(api, keys));
    const { worker } = await startWorker(api.outbox, newer);
    expect(await worker.runOnce()).toEqual(["PAYLOAD_UNREADABLE"]);
    await db.query("UPDATE identity.outbox_messages SET next_attempt_at = statement_timestamp() + interval '1 hour'");
    await sleep(1050);
    await enqueue(api, newer);
    expect(await worker.runOnce()).toEqual(["DELIVERED"]);
  });
  it("reaches a good message behind damaged ones while the key is in doubt (SP-008, H1)", async () => {
    const good = await enqueue(api, keys);
    for (let i = 0; i < 3; i++) await damage(await enqueue(api, keys));
    await db.query("UPDATE identity.outbox_messages SET last_error = 'PAYLOAD_UNREADABLE'");
    await db.query("UPDATE identity.outbox_messages SET next_attempt_at = statement_timestamp() - interval '1 second' WHERE message_id = $1", [good]);
    await db.query("UPDATE identity.outbox_messages SET next_attempt_at = statement_timestamp() - interval '2 seconds' WHERE message_id <> $1", [good]);
    const seen: string[] = [];
    for (let i = 0; i < 4; i++) {
      const [message] = await api.outbox.claimInDoubt(RULE, ["o1"]);
      if (!message) throw new Error("nothing claimed");
      seen.push(message.messageId);
      await api.outbox.release(message, 0, "PAYLOAD_UNREADABLE", true);
    }
    expect([new Set(seen).size, seen[3]]).toEqual([4, good]);
  });
  it("tries a message that nobody failed to read first", async () => {
    await enqueue(api, keys);
    await db.query("UPDATE identity.outbox_messages SET last_error = 'PAYLOAD_UNREADABLE', next_attempt_at = statement_timestamp() - interval '1 hour'");
    const fresh = [await enqueue(api, keys), await enqueue(api, keys)];
    expect((await api.outbox.claimInDoubt(RULE, ["o1"])).map(({ messageId }) => messageId)).toEqual([fresh[1]]);
  });
  it("ends a message whose row was changed, and keeps the key", async () => {
    const id = await enqueue(api, keys);
    await db.query("UPDATE identity.outbox_messages SET expires_at = expires_at + interval '1 day'");
    await enqueue(api, keys);
    const { worker, sender } = await startWorker(api.outbox, keys);
    expect([...await worker.runOnce()].sort()).toEqual(["DELIVERED", "FAILED"]);
    expect(await row(db, id)).toMatchObject({ status: "FAILED", last_error: "PAYLOAD_INVALID", ...ENDED });
    expect(sender.sent).toHaveLength(1);
  });
});

describe("start and stop", () => {
  it("polls until it is stopped, and lets a delivery finish", async () => {
    const { worker, sender } = await startWorker(api.outbox, keys);
    worker.start();
    expect(() => { worker.start(); }).toThrow("already started");
    let finish: () => void = () => undefined;
    sender.answer = () => new Promise((done) => { finish = done; });
    const id = await enqueue(api, keys);
    await expect.poll(() => sender.sent.length).toBe(1);
    let stopped = false;
    const stopping = worker.stop().then(() => { stopped = true; });
    await sleep(50);
    expect(stopped).toBe(false);
    finish();
    await stopping;
    expect((await row(db, id)).status).toBe("DELIVERED");
    await enqueue(api, keys);
    await sleep(250);
    expect(sender.sent).toHaveLength(1);
    worker.start();
    await expect.poll(() => sender.sent.length).toBe(2);
    finish();
    await worker.stop();
    await worker.stop();
  });
  it("ignores an observer that fails", async () => {
    for (const observe of [() => { throw new Error("broken"); }, () => Promise.reject(new Error("broken"))]) {
      const id = await enqueue(api, keys);
      const worker = await createMailWorker(settings(), { queue: api.outbox, keys, checks: [], mail: new TestSender(), observe });
      expect(await worker.runOnce()).toEqual(["DELIVERED"]);
      expect((await row(db, id)).status).toBe("DELIVERED");
    }
  });
});
