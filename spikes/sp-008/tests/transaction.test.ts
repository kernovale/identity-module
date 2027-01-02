import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { KeyUnavailableError } from "../../sp-005/src/keyring.ts";
import { SecretCipher } from "../../sp-005/src/secrets.ts";
import { claim, finish, OutboxWorker, sealMessage } from "../src/outbox.ts";
import { proofIsLive, registerPending, resend } from "../src/registration.ts";
import { cipher, createFixture, key, policy, sleep, until, type Fixture } from "./support.ts";

let f: Fixture;
beforeAll(async () => { f = await createFixture(); });
afterAll(() => f.close());
const drain = async () => { await f.test.query("admin", "DELETE FROM identity.outbox_messages"); };
beforeEach(drain);
const counts = async () => (await f.test.query("admin", `SELECT (SELECT count(*) FROM identity.accounts)::int a, (SELECT count(*) FROM identity.account_email_claims)::int c,
  (SELECT count(*) FROM identity.security_action_tokens)::int t, (SELECT count(*) FROM identity.security_events)::int e, (SELECT count(*) FROM identity.outbox_messages)::int o`)).rows[0] as unknown;

describe("one transaction for state, audit and message", () => {
  it("stores all of them together", async () => {
    const before = await counts() as Record<string, number>;
    await registerPending(f.db, cipher, "all@example.test");
    expect(await counts()).toEqual(Object.fromEntries(Object.entries(before).map(([k, v]) => [k, v + 1])));
  });

  it("writes them in the same database transaction, so a crash cannot separate them", async () => {
    const { accountId, tokenId, messageId } = await registerPending(f.db, cipher, "same@example.test");
    const { rows } = await f.test.query("admin", `SELECT xmin::text FROM identity.accounts WHERE account_id = $1
      UNION SELECT xmin::text FROM identity.account_email_claims WHERE account_id = $1 UNION SELECT xmin::text FROM identity.security_action_tokens WHERE token_id = $2
      UNION SELECT xmin::text FROM identity.security_events WHERE subject_account_id = $1 UNION SELECT xmin::text FROM identity.outbox_messages WHERE message_id = $3`, [accountId, tokenId, messageId]);
    expect(rows).toHaveLength(1);
  });

  it("stores none of them when the work fails after the message was written", async () => {
    const before = await counts();
    await expect(registerPending(f.db, cipher, "abort@example.test", 3_600_000, { beforeCommit: () => Promise.reject(new Error("abort")) })).rejects.toThrow("abort");
    expect(await counts()).toEqual(before);
  });

  it("stores none of them when the connection dies before COMMIT", async () => {
    const before = await counts();
    const client = f.client("-c application_name=victim");
    await expect(registerPending(client, cipher, "killed@example.test", 3_600_000, { beforeCommit: async () => {
      await f.test.query("admin", "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = 'victim'");
    } })).rejects.toThrow();
    expect(await counts()).toEqual(before);
  });

  it("does not show a worker an uncommitted message", async () => {
    const { messageId } = await registerPending(f.db, cipher, "visible@example.test");
    let seen: string[] = [];
    await registerPending(f.db, cipher, "hidden@example.test", 3_600_000, { beforeCommit: async () => { seen = (await claim(f.client(), policy, 50)).map((m) => m.message_id); } });
    expect(seen).toEqual([messageId]);
  });

  it("writes nothing when the encryption key is missing", async () => {
    const before = await counts();
    const broken = { seal: () => { throw new KeyUnavailableError("outage"); } } as unknown as SecretCipher;
    await expect(registerPending(f.db, broken, "nokey@example.test")).rejects.toBeInstanceOf(KeyUnavailableError);
    expect(await counts()).toEqual(before);
  });
});

describe("encrypted payload", () => {
  it("keeps address and proof out of the message row", async () => {
    const issued = await registerPending(f.db, cipher, "secret-person@example.test");
    const row = await f.row(issued.messageId);
    const dump = Object.values(row).map((v) => (Buffer.isBuffer(v) ? v.toString("latin1") + v.toString("hex") : String(v))).join("|").toLowerCase();
    for (const secret of ["secret-person", issued.proof.toLowerCase(), Buffer.from("secret-person").toString("hex")]) expect(dump).not.toContain(secret);
  });

  it("binds the payload to its message, type and expiry", async () => {
    const sent: string[] = [];
    const worker = new OutboxWorker(f.db, cipher, (m) => { sent.push(m.messageId); return Promise.resolve(); }, { ...policy, concurrency: 50 });
    const [moved, source, relabelled, extended, intact] = [await registerPending(f.db, cipher, "b1@example.test"), await registerPending(f.db, cipher, "b2@example.test"),
      await registerPending(f.db, cipher, "b3@example.test"), await registerPending(f.db, cipher, "b4@example.test"), await registerPending(f.db, cipher, "b5@example.test")];
    await f.test.query("admin", `UPDATE identity.outbox_messages t SET payload_ciphertext = s.payload_ciphertext, payload_nonce = s.payload_nonce, payload_tag = s.payload_tag
      FROM identity.outbox_messages s WHERE t.message_id = $1 AND s.message_id = $2`, [moved.messageId, source.messageId]);
    await f.test.query("admin", "UPDATE identity.outbox_messages SET type = 'PASSWORD_RESET' WHERE message_id = $1", [relabelled.messageId]);
    await f.test.query("admin", "UPDATE identity.outbox_messages SET expires_at = expires_at + interval '1 day' WHERE message_id = $1", [extended.messageId]);
    await worker.runOnce();
    expect(sent.sort()).toEqual([source.messageId, intact.messageId].sort());
    // Not authentic: could also be our key, so it waits. Authentic but different: final.
    expect(await f.row(moved.messageId)).toMatchObject({ status: "PENDING", attempt_count: 0, last_error: "PAYLOAD_UNREADABLE" });
    for (const bad of [relabelled, extended]) expect(await f.row(bad.messageId)).toMatchObject({ status: "FAILED", last_error: "PAYLOAD_INVALID", payload_ciphertext: null });
  });

  it("delivers a message sealed with the previous key after a rotation", async () => {
    const issued = await registerPending(f.db, cipher, "rotated@example.test");
    const rotated = new SecretCipher("outbox-payload", [key("k2", "ab".repeat(32)), key("k1", undefined, "VERIFICATION_ONLY")]);
    const worker = new OutboxWorker(f.db, rotated, () => Promise.resolve(), policy);
    expect(await worker.runOnce()).toEqual(["DELIVERED"]);
    expect(await f.row(issued.messageId)).toMatchObject({ status: "DELIVERED" });
  });

  it("keeps a message while its key is missing, without using up attempts, and sends it afterwards", async () => {
    const issued = await registerPending(f.db, cipher, "keyloss@example.test");
    const other = new SecretCipher("outbox-payload", [key("k9", "cd".repeat(32))]);
    const sent: string[] = [];
    const deliver = (m: { messageId: string }) => { sent.push(m.messageId); return Promise.resolve(); };
    for (let i = 0; i < policy.maxAttempts + 2; i++) {
      expect(await new OutboxWorker(f.db, other, deliver, policy).runOnce()).toEqual(["KEY_UNAVAILABLE"]);
      await f.test.query("admin", "UPDATE identity.outbox_messages SET next_attempt_at = now() WHERE message_id = $1", [issued.messageId]);
    }
    expect(sent).toEqual([]);
    expect(await f.row(issued.messageId)).toMatchObject({ status: "PENDING", attempt_count: 0, last_error: "KEY_UNAVAILABLE" });
    expect(await new OutboxWorker(f.db, cipher, deliver, policy).runOnce()).toEqual(["DELIVERED"]);
  });

  it("does not lose messages when one worker has wrong bytes under the right key ID", async () => {
    const issued = await registerPending(f.db, cipher, "wrongbytes@example.test");
    const wrong = new SecretCipher("outbox-payload", [key("k1", "ef".repeat(32))]);
    expect(await new OutboxWorker(f.db, wrong, () => Promise.reject(new Error("must not send")), { ...policy, backoffBaseMs: 10_000, backoffCapMs: 20_000 }).runOnce()).toEqual(["PAYLOAD_UNREADABLE"]);
    const row = await f.row(issued.messageId);
    expect((row["next_attempt_at"] as Date).getTime() - Date.now()).toBeGreaterThan(4000);
    await f.test.query("admin", "UPDATE identity.outbox_messages SET next_attempt_at = now()");
    expect(await new OutboxWorker(f.db, cipher, () => Promise.resolve(), policy).runOnce()).toEqual(["DELIVERED"]);
  });

  it("does not let a worker with a wrong key take the queue from a healthy one", async () => {
    const slow = { ...policy, backoffBaseMs: 1000, backoffCapMs: 2000 };
    await Promise.all(Array.from({ length: 40 }, (_, i) => registerPending(f.db, cipher, `shared${String(i)}@example.test`)));
    const events: string[] = [];
    const observe = (event: { code: string }) => { events.push(event.code); };
    const count = (code: string) => events.filter((e) => e === code).length;
    const wrong = new SecretCipher("outbox-payload", [key("k1", "ef".repeat(32))]);
    const bad = new OutboxWorker(f.client(), wrong, () => Promise.resolve(), slow, observe);
    const good = new OutboxWorker(f.db, cipher, () => sleep(50), slow, observe);
    bad.start();
    good.start();
    await until(() => count("DELIVERED") === 40, 8000);
    await Promise.all([bad.stop(), good.stop()]);
    // One full batch, then one message per pause.
    expect(count("PAYLOAD_UNREADABLE")).toBeGreaterThan(0);
    expect(count("PAYLOAD_UNREADABLE")).toBeLessThanOrEqual(slow.concurrency + 8);
  });

  describe("with many messages nobody can read in front of new ones", () => {
    const patient = { ...policy, backoffBaseMs: 1000, backoffCapMs: 2000 };
    const current = new SecretCipher("outbox-payload", [key("k2", "ab".repeat(32)), key("k1", undefined, "REVOKED")]);
    let run = 0;
    /** Runs one worker until five new messages are out. Returns how long that took and the events. */
    const deliverNew = async (worker: SecretCipher, old: SecretCipher, beforeNew: (running: OutboxWorker) => Promise<void> = () => Promise.resolve()) => {
      const suffix = `${String(run++)}@example.test`;
      for (let i = 0; i < 30; i++) await registerPending(f.db, old, `old${String(i)}-${suffix}`);
      await f.test.query("admin", "UPDATE identity.outbox_messages SET next_attempt_at = now() - interval '1 minute', created_at = now() - interval '1 minute'");
      const events: { code: string; waiting?: number }[] = [];
      const sender = new OutboxWorker(f.db, worker, () => Promise.resolve(), patient, (event) => { events.push(event); });
      await beforeNew(sender);
      for (let i = 0; i < 5; i++) await registerPending(f.db, worker, `new${String(i)}-${suffix}`);
      const delivered = () => events.filter((e) => e.code === "DELIVERED").length;
      const started = performance.now();
      sender.start();
      try { await until(() => delivered() >= 5, 8000); } finally { await sender.stop(); }
      return { took: performance.now() - started, events };
    };

    it("does not let messages with a revoked key delay them, and reports how many wait", async () => {
      const { took, events } = await deliverNew(current, cipher);
      expect(took).toBeLessThan(patient.backoffBaseMs / 2);
      expect(events.filter((e) => e.code === "KEY_UNAVAILABLE" && e.waiting === undefined)).toHaveLength(patient.concurrency);
      expect(events).toContainEqual({ code: "KEY_UNAVAILABLE", waiting: 30 });
      const { rows } = await f.test.query("admin", "SELECT count(*)::int AS n FROM identity.outbox_messages WHERE status = 'PENDING' AND attempt_count = 0");
      expect(rows).toEqual([{ n: 30 }]);
    });

    it("delays them by one pause at most when the key bytes were replaced under the same ID", async () => {
      const replaced = new SecretCipher("outbox-payload", [key("k1", "ab".repeat(32))]);
      const { took } = await deliverNew(replaced, cipher);
      expect(took).toBeLessThan(patient.backoffBaseMs * 1.5);
    });

    it("does not delay them at all once the key has worked", async () => {
      const replaced = new SecretCipher("outbox-payload", [key("k1", "ab".repeat(32))]);
      const { took } = await deliverNew(replaced, cipher, async (sender) => {
        await f.test.query("admin", "UPDATE identity.outbox_messages SET next_attempt_at = now() + interval '1 hour'");
        await registerPending(f.db, replaced, "proof@example.test");
        expect(await sender.runOnce()).toEqual(["DELIVERED"]);
        await f.test.query("admin", "UPDATE identity.outbox_messages SET next_attempt_at = now() - interval '1 minute' WHERE status = 'PENDING'");
      });
      expect(took).toBeLessThan(patient.backoffBaseMs / 2);
    });

    it("keeps using a good key while another one is in doubt", async () => {
      const mixed = new SecretCipher("outbox-payload", [key("k2", "ab".repeat(32)), key("k1", "ef".repeat(32), "VERIFICATION_ONLY")]);
      const { took } = await deliverNew(mixed, cipher);
      expect(took).toBeLessThan(patient.backoffBaseMs / 2);
    });

    it("tries a doubted key with the newest message that is not known to be unreadable", async () => {
      const ids: string[] = [];
      for (let i = 0; i < 3; i++) ids.push((await registerPending(f.db, cipher, `probe${String(i)}@example.test`)).messageId);
      await f.test.query("admin", "UPDATE identity.outbox_messages SET last_error = 'PAYLOAD_UNREADABLE' WHERE message_id = $1", [ids[2]]);
      expect((await claim(f.db, policy, 1, ["k1"], true)).map((m) => m.message_id)).toEqual([ids[1]]);
      expect(await claim(f.db, policy, 5, ["k2"], true)).toEqual([]);
      expect(await claim(f.db, policy, 5, ["k1"])).toEqual([]);
    });
  });

  it("tries a doubted key with one message per pause", async () => {
    await Promise.all(Array.from({ length: 12 }, (_, i) => registerPending(f.db, cipher, `single${String(i)}@example.test`)));
    const worker = new OutboxWorker(f.db, new SecretCipher("outbox-payload", [key("k1", "ef".repeat(32))]), () => Promise.resolve(), { ...policy, backoffBaseMs: 400 });
    const claimed: number[] = [];
    for (let i = 0; i < 2; i++) {
      claimed.push((await worker.runOnce()).length, (await worker.runOnce()).length);
      await sleep(450);
    }
    expect(claimed).toEqual([policy.concurrency, 0, 1, 0]);
  });

  it("tries every doubted key again, also when another one has no messages left", async () => {
    const second = new SecretCipher("outbox-payload", [key("k2", "ab".repeat(32))]);
    const both = new SecretCipher("outbox-payload", [key("k2", "ab".repeat(32)), key("k1", undefined, "VERIFICATION_ONLY")]);
    const events: { code: string; waiting?: number }[] = [];
    const worker = new OutboxWorker(f.db, both, () => Promise.resolve(), { ...policy, backoffBaseMs: 200 }, (event) => { events.push(event); });
    for (const [i, sender] of [cipher, second].entries()) {
      await registerPending(f.db, sender, `doubt${String(i)}@example.test`);
      await f.test.query("admin", "UPDATE identity.outbox_messages SET payload_tag = decode(repeat('00', 16), 'hex')");
      expect(await worker.runOnce()).toEqual(["PAYLOAD_UNREADABLE"]);
      await drain();
    }
    await registerPending(f.db, second, "good@example.test");
    await sleep(250);
    expect(await worker.runOnce()).toEqual(["DELIVERED"]);
    await until(() => events.some((e) => e.code === "DELIVERED"));
    expect(events).toContainEqual({ code: "PAYLOAD_UNREADABLE", waiting: 1 });
  });

  it("leaves an unknown envelope version for a newer worker", async () => {
    const issued = await registerPending(f.db, cipher, "version@example.test");
    const sealed = cipher.seal(Buffer.from(JSON.stringify({ v: 2 })), issued.messageId);
    await f.test.query("admin", "UPDATE identity.outbox_messages SET payload_ciphertext = $2, payload_nonce = $3, payload_tag = $4 WHERE message_id = $1",
      [issued.messageId, sealed.ciphertext, sealed.nonce, sealed.tag]);
    expect(await new OutboxWorker(f.db, cipher, () => Promise.reject(new Error("must not send")), policy).runOnce()).toEqual(["PAYLOAD_UNREADABLE"]);
    expect(await f.row(issued.messageId)).toMatchObject({ status: "PENDING", attempt_count: 0 });
  });

  it("refuses a revoked key like a missing one", async () => {
    await registerPending(f.db, cipher, "revoked@example.test");
    const revoked = new SecretCipher("outbox-payload", [key("k2", "ab".repeat(32)), key("k1", undefined, "REVOKED")]);
    expect(await new OutboxWorker(f.db, revoked, () => Promise.reject(new Error("must not send")), policy).runOnce()).toEqual(["KEY_UNAVAILABLE"]);
  });
});

describe("a newer proof", () => {
  it("cancels the waiting message of the older one", async () => {
    const first = await registerPending(f.db, cipher, "again@example.test");
    const second = await resend(f.db, cipher, first.accountId, "again@example.test");
    const proofs: string[] = [];
    await new OutboxWorker(f.db, cipher, (m) => { proofs.push(m.proof); return Promise.resolve(); }, policy).runOnce();
    expect(proofs).toEqual([second.proof]);
    expect(await f.row(first.messageId)).toMatchObject({ status: "CANCELLED", payload_ciphertext: null });
  });

  it("takes a claimed message away from its worker before it is sent", async () => {
    const first = await registerPending(f.db, cipher, "claimed@example.test");
    const [held] = await claim(f.db, policy);
    await resend(f.db, cipher, first.accountId, "claimed@example.test");
    expect(held?.message_id).toBe(first.messageId);
    expect(await finish(f.db, held!, "DELIVERED")).toBe(false);
    expect(await f.row(first.messageId)).toMatchObject({ status: "CANCELLED" });
  });

  it("is noticed by a worker between its claim and its delivery", async () => {
    const first = await registerPending(f.db, cipher, "between@example.test");
    let transactions = 0;
    // The worker's transactions are: sweep, claim, last check. Replace the proof right before the third.
    const interrupted = new Proxy(f.db, { get(target, name) {
      if (name !== "$transaction") return Reflect.get(target, name) as unknown;
      return async (...args: Parameters<typeof target.$transaction>) => {
        if (++transactions === 3) await resend(f.db, cipher, first.accountId, "between@example.test");
        return target.$transaction(...args);
      };
    } });
    const worker = new OutboxWorker(interrupted, cipher, () => Promise.reject(new Error("must not send")), policy);
    expect(await worker.runOnce()).toEqual(["NOT_SENT"]);
    expect(await f.row(first.messageId)).toMatchObject({ status: "CANCELLED" });
  });

  it("leaves a mail that was already on its way with a worthless proof", async () => {
    const first = await registerPending(f.db, cipher, "late@example.test");
    let second: string | undefined;
    const worker = new OutboxWorker(f.db, cipher, async () => { second = (await resend(f.db, cipher, first.accountId, "late@example.test")).proof; }, { ...policy, concurrency: 1 });
    expect(await worker.runOnce()).toEqual(["LOST"]);
    expect(await proofIsLive(f.db, first.proof)).toBe(false);
    expect(await proofIsLive(f.db, second!)).toBe(true);
  });
});

it("repeats type and expiry inside the sealed envelope", () => {
  const expires = new Date("2030-01-01T00:00:00Z");
  const message = sealMessage(cipher, "T", "00000000-0000-4000-8000-000000000000", { to: "a@example.test", proof: "p" }, expires);
  expect(JSON.parse(cipher.open(message.sealed, message.messageId, new Date()).toString("utf8"))).toMatchObject({ v: 1, type: "T", expiresAt: expires.toISOString() });
});
