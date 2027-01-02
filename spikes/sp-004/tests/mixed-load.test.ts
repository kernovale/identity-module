// Login and registration together, with real Argon2id and PostgreSQL (M3 decision A8).
import { setTimeout as sleep } from "node:timers/promises";
import * as crypto from "node:crypto";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { Pool } from "../../sp-003/src/m3.ts";
import { createM3Database, type M3Database } from "../../sp-003/support/m3-db.ts";
import { addAccounts, emailOf } from "../src/accounts.ts";
import { login, register, type Replica } from "../src/flows.ts";
import { KdfGate, KdfOverloadedError } from "../src/kdf-gate.ts";
import { hashPassword, normalizeForLogin } from "../src/password.ts";

// The real Argon2id, only counted.
vi.mock("node:crypto", async (original) => { const real = await original<typeof crypto>(); return { ...real, argon2: vi.fn(real.argon2) }; });
const argon2 = vi.mocked(crypto.argon2);

const right = normalizeForLogin("correct horse battery staple")!;
const wrong = normalizeForLogin("wrong horse battery staple")!;
let db: M3Database; let pool: Pool; let hash: string;
beforeAll(async () => { db = await createM3Database(); pool = db.runtime(); hash = await hashPassword(right); await addAccounts(db.admin, 100, hash); });
afterAll(() => db.close());
const replica = (extra: Partial<Replica> = {}): Replica => ({ pool, gate: new KdfGate({ concurrency: 1, queue: 8, maxWaitMs: 2000 }), minimumMs: 0, phaseMs: 0, dummyHash: hash, ...extra });
const openTransactions = async () => (await db.admin.query("SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND usename LIKE '%_runtime' AND xact_start IS NOT NULL")).rowCount;
const number = async (sql: string) => Number((await db.admin.query(`SELECT count(*) AS n FROM identity.${sql}`)).rows[0].n);

it("one queue for both: with one place busy, 8 of 60 are served, the rest refused at once, counting nothing, and memory stays bounded", async () => {
  const r = replica();
  const [failures, accounts] = [await number("authentication_lockouts WHERE device_id IS NULL AND lock_level = 0"), await number("accounts")];
  const before = process.memoryUsage.rss();
  let peak = before;
  const sampler = setInterval(() => { peak = Math.max(peak, process.memoryUsage.rss()); }, 2);
  // The one place stays busy until every request has reached the queue, so the result does not depend on timing.
  let free = () => {};
  const busy = r.gate.run(() => new Promise<void>((resolve) => { free = resolve; }));
  let arrived = 0;
  const run = r.gate.run.bind(r.gate);
  r.gate.run = (work) => { const waiting = run(work); if (++arrived === 60) free(); return waiting; };
  const results = await Promise.allSettled(Array.from({ length: 60 }, (_, i) => (i % 2 ? login(r, emailOf("active", i), wrong) : register(r, `NEW${i}@EXAMPLE.TEST`, wrong))));
  await busy;
  clearInterval(sampler);
  const refused = results.filter((x) => x.status === "rejected");
  expect(results.length - refused.length).toBe(8);
  for (const x of refused) expect(x.reason).toBeInstanceOf(KdfOverloadedError);
  const written = await number("authentication_lockouts WHERE device_id IS NULL AND lock_level = 0") - failures + await number("accounts") - accounts;
  expect(written).toBe(8);
  expect((peak - before) / 2 ** 20).toBeLessThan(250); // 60 hashes at once would need 3.8 GiB
});

describe("what hides the account", () => {
  it.each(["unknown", "pending", "active", "suspended", "locked"] as const)("%s: a login makes exactly one real hash, in the queue", async (kind) => {
    const gate = new KdfGate({ concurrency: 1, queue: 8, maxWaitMs: 2000 });
    const hashes: number[] = [];
    const run = gate.run.bind(gate);
    gate.run = (work) => run(async () => { const started = performance.now(); try { return await work(); } finally { hashes.push(performance.now() - started); } });
    argon2.mockClear();
    expect(await login(replica({ gate }), emailOf(kind, 90), wrong)).toBe(false);
    expect(argon2).toHaveBeenCalledTimes(1);
    expect(hashes).toHaveLength(1);
    expect(hashes[0]).toBeGreaterThan(5); // 64 MiB and three passes take longer on any machine
  });
  it.each([["login", login], ["register", register]] as const)("%s takes the minimum time for a known and an unknown address", async (_name, flow) => {
    for (const email of [emailOf("active", 91), `MINIMUM-${_name}@EXAMPLE.TEST`.toUpperCase()]) {
      const started = performance.now();
      await flow(replica({ minimumMs: 700 }), email, wrong);
      expect(performance.now() - started).toBeGreaterThanOrEqual(698);
    }
  });
  it.each(["unknown", "pending", "active", "suspended", "locked"] as const)("%s: a login takes the fixed time before and after the hash", async (kind) => {
    const phases = { before: 0, after: 0 };
    await login(replica({ phaseMs: 200 }), emailOf(kind, 93), wrong, phases);
    expect(Math.min(phases.before, phases.after)).toBeGreaterThanOrEqual(198);
  });
  it("registration makes one hash in the queue and none beside it, for a taken and a free address", async () => {
    for (const email of [emailOf("active", 94), "ONEHASH@EXAMPLE.TEST"]) {
      const gate = new KdfGate({ concurrency: 1, queue: 8, maxWaitMs: 2000 });
      let inQueue = 0;
      const run = gate.run.bind(gate);
      gate.run = (work) => run(async () => { inQueue++; return work(); });
      argon2.mockClear();
      await register(replica({ gate }), email, wrong);
      expect([inQueue, argon2.mock.calls.length]).toEqual([1, 1]);
    }
  });
  it("registration takes the fixed time after the hash for a taken and a free address", async () => {
    for (const email of [emailOf("active", 92), "PHASE@EXAMPLE.TEST"]) {
      const phases = { before: 0, after: 0 };
      await register(replica({ phaseMs: 200 }), email, wrong, phases);
      expect(phases.after).toBeGreaterThanOrEqual(198);
    }
  });
});

describe("no transaction is open", () => {
  it("while a password is hashed", async () => {
    const gate = new KdfGate({ concurrency: 1, queue: 8, maxWaitMs: 2000 });
    const seen: (number | null)[] = [];
    const run = gate.run.bind(gate);
    gate.run = (work) => run(async () => { seen.push(await openTransactions()); return work(); });
    await login(replica({ gate }), emailOf("active", 1), right);
    await register(replica({ gate }), "HASHING@EXAMPLE.TEST", wrong);
    expect(seen).toEqual([0, 0]);
  });
  it("during the pause, and the place in the queue is free", async () => {
    const r = replica({ phaseMs: 400 });
    const running = login(r, emailOf("active", 2), right);
    const sid = async () => number(`sessions JOIN identity.account_email_claims USING (account_id) WHERE normalized_email = '${emailOf("active", 2)}'`);
    while (await sid() === 0) await sleep(5); // committed, and now only waiting
    expect(await Promise.race([running.then(() => "answered"), openTransactions()])).toBe(0);
    expect(r.gate.load).toEqual({ running: 0, queued: 0 });
    expect(await running).toBe(true);
  });
});

it("a failed decision takes the fixed time too", async () => {
  const r = replica({ phaseMs: 200 });
  await db.admin.query("ALTER TABLE identity.authentication_lockouts RENAME TO moved");
  const phases = { before: 0, after: 0 };
  try { await expect(login(r, emailOf("active", 3), wrong, phases)).rejects.toThrow(); } finally { await db.admin.query("ALTER TABLE identity.moved RENAME TO authentication_lockouts"); }
  expect(phases.before).toBeGreaterThanOrEqual(198);
  expect(phases.after).toBeGreaterThanOrEqual(198);
});

it("18 parallel logins for one account from two replicas: five failures count, and each decision stays far below the fixed time", async () => {
  const replicas = [replica(), replica({ pool: db.runtime() })];
  await Promise.all(replicas.flatMap((r) => Array.from({ length: 9 }, () => r.pool.query("SELECT pg_sleep(0.05)")))); // connections are open
  const phases = Array.from({ length: 18 }, () => ({ before: 0, after: 0 }));
  await Promise.all(phases.map((p, i) => login(replicas[i % 2]!, emailOf("active", 50), wrong, p)));
  const { rows } = await db.admin.query("SELECT lock_level, cardinality(recent_failures) AS n FROM identity.authentication_lockouts JOIN identity.account_email_claims USING (account_id) WHERE normalized_email = $1", [emailOf("active", 50)]);
  expect(rows).toEqual([{ lock_level: 1, n: 0 }]);
  expect(Math.max(...phases.map((p) => p.after))).toBeLessThan(100);
});
