import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { httpDelivery } from "../src/http-delivery.ts";
import { OutboxWorker } from "../src/outbox.ts";
import { registerPending } from "../src/registration.ts";
import { cipher, createFixture, createSink, policy, sleep, spawnWorker, until, type Fixture } from "./support.ts";

let f: Fixture;
let n = 0;
beforeAll(async () => { f = await createFixture(); });
afterAll(() => f.close());
beforeEach(async () => { await f.test.query("admin", "DELETE FROM identity.outbox_messages"); });
const add = () => registerPending(f.db, cipher, `c${String(n++)}@example.test`);

describe("a worker process killed with SIGKILL", () => {
  it("before delivery: another worker sends the message once the lease ends, not earlier", async () => {
    const { messageId } = await add();
    const sink = await createSink();
    const crashed = spawnWorker({ WORKER_DB: f.test.url("runtime"), WORKER_MODE: "claim-only" });
    await until(() => crashed.output().includes("claimed 1"));
    crashed.child.kill("SIGKILL");
    await crashed.exited;
    const worker = new OutboxWorker(f.db, cipher, httpDelivery(sink.url), policy);
    expect(await worker.runOnce()).toEqual([]);
    expect(sink.received).toEqual([]);
    await sleep(policy.leaseMs);
    expect(await worker.runOnce()).toEqual(["DELIVERED"]);
    expect(sink.received.map((m) => m.messageId)).toEqual([messageId]);
    expect(await f.row(messageId)).toMatchObject({ status: "DELIVERED", attempt_count: 2 });
    await sink.close();
  });

  it("after the provider accepted, before the result was stored: sent twice with the same message ID", async () => {
    const { messageId, proof } = await add();
    let accept = false;
    const sink = await createSink((response) => { if (accept) response.end(); }); // The first request is received but never answered.
    const crashed = spawnWorker({ WORKER_DB: f.test.url("runtime"), WORKER_SINK: sink.url });
    await until(() => sink.received.length === 1);
    crashed.child.kill("SIGKILL");
    await crashed.exited;
    accept = true;
    await sleep(policy.leaseMs);
    expect(await new OutboxWorker(f.db, cipher, httpDelivery(sink.url), policy).runOnce()).toEqual(["DELIVERED"]);
    expect(sink.received.map((m) => [m.messageId, m.proof])).toEqual([[messageId, proof], [messageId, proof]]);
    await sink.close();
  });

  it("every time: the message ends as failed instead of crashing workers for ever", async () => {
    const { messageId } = await add();
    for (let i = 0; i < policy.maxAttempts; i++) {
      const crashed = spawnWorker({ WORKER_DB: f.test.url("runtime"), WORKER_MODE: "claim-only" });
      await until(() => crashed.output().includes("claimed 1"));
      crashed.child.kill("SIGKILL");
      await crashed.exited;
      await f.test.query("admin", "UPDATE identity.outbox_messages SET lease_until = now() WHERE message_id = $1", [messageId]);
    }
    expect(await new OutboxWorker(f.db, cipher, () => Promise.reject(new Error("must not send")), policy).runOnce()).toEqual([]);
    expect(await f.row(messageId)).toMatchObject({ status: "FAILED", last_error: "ATTEMPTS_EXHAUSTED", payload_ciphertext: null });
  });

  it("but SIGTERM finishes the delivery and exits", async () => {
    const { messageId } = await add();
    const sink = await createSink((response) => { setTimeout(() => { response.end(); }, 200); });
    const worker = spawnWorker({ WORKER_DB: f.test.url("runtime"), WORKER_SINK: sink.url });
    await until(() => sink.received.length === 1);
    worker.child.kill("SIGTERM");
    await worker.exited;
    expect(worker.child.exitCode).toBe(0);
    expect(await f.row(messageId)).toMatchObject({ status: "DELIVERED", attempt_count: 1 });
    await sink.close();
  });
});

describe("outages", () => {
  it("resends when the database fails after a successful delivery", async () => {
    const { messageId } = await add();
    const client = f.client("-c application_name=cut");
    let sends = 0;
    const cut = async () => {
      sends++;
      await f.test.query("admin", `ALTER ROLE ${f.test.roles.runtime} NOLOGIN`);
      await f.test.query("admin", "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = 'cut'");
    };
    expect(await new OutboxWorker(client, cipher, cut, policy).runOnce()).toEqual(["UNRECORDED"]);
    expect(await f.row(messageId)).toMatchObject({ status: "LEASED", attempt_count: 1 });
    await f.test.query("admin", `ALTER ROLE ${f.test.roles.runtime} LOGIN`);
    await sleep(policy.leaseMs);
    expect(await new OutboxWorker(f.client(), cipher, () => { sends++; return Promise.resolve(); }, policy).runOnce()).toEqual(["DELIVERED"]);
    expect(sends).toBe(2);
  });

  it("a running worker reports a database outage and continues afterwards", async () => {
    const errors: string[] = [];
    const sent: string[] = [];
    const worker = new OutboxWorker(f.client("-c application_name=loop"), cipher, (m) => { sent.push(m.messageId); return Promise.resolve(); }, policy, (event) => { if (event.code !== "DELIVERED") errors.push(event.code); });
    worker.start();
    await f.test.query("admin", `ALTER ROLE ${f.test.roles.runtime} NOLOGIN`);
    await f.test.query("admin", "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = 'loop'");
    await until(() => errors.length > 1);
    await f.test.query("admin", `ALTER ROLE ${f.test.roles.runtime} LOGIN`);
    const { messageId } = await registerPending(f.client(), cipher, "afterwards@example.test");
    await until(() => sent.includes(messageId));
    await worker.stop();
    expect(new Set(errors)).toEqual(new Set(["OUTBOX_UNAVAILABLE"]));
  });

  it("maps provider answers to retry or refusal over a real connection", async () => {
    await add();
    let status = 503;
    const sink = await createSink((response) => { response.statusCode = status; response.end(); });
    const worker = new OutboxWorker(f.db, cipher, httpDelivery(sink.url), policy);
    expect(await worker.runOnce()).toEqual(["RETRY"]);
    status = 422;
    await f.test.query("admin", "UPDATE identity.outbox_messages SET next_attempt_at = now()");
    expect(await worker.runOnce()).toEqual(["FAILED"]);
    await add();
    await sink.close();
    expect(await worker.runOnce()).toEqual(["RETRY"]); // Connection refused.
  });
});
