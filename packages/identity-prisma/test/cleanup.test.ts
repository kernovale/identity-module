import { randomBytes, randomUUID } from "node:crypto";
import { afterAll, afterEach, beforeAll, beforeEach, expect, it } from "vitest";
import { cleanUp } from "../src/index.js";
import { clear, createApi, createDatabase, DONE, type TestDatabase } from "./support.js";

let db: TestDatabase;
beforeAll(async () => { db = await createDatabase(); });
beforeEach(() => clear(db));
afterEach(async () => { await db.endSessions(); await db.closeReplicas(); });
afterAll(() => db.close());

const run = (batch?: number) => cleanUp({ connectionString: db.url("maintenance") }, batch);
const NOTHING = { registrations: 0, proofs: 0, messages: 0, rateLimits: 0, securityEvents: 0, sessions: 0, familiarDevices: 0, refusalCounts: 0 };
const account = async (status: string, age: string, activated: boolean) => {
  const id = randomUUID();
  await db.query("INSERT INTO identity.accounts (account_id, status, created_at, updated_at, activated_at, deleted_at) VALUES ($1, $2, now() - $3::interval, now(), CASE WHEN $4 THEN now() END, CASE WHEN $2 = 'DELETED' THEN now() END)", [id, status, age, activated]);
  return id;
};
const ids = async (table: string, column: string) => (await db.query<{ id: string }>(`SELECT ${column} AS id FROM identity.${table}`)).map((row) => row.id).sort();

it("removes registrations that were never completed and keeps everything else", async () => {
  await account("PENDING_VERIFICATION", "24 hours 1 minute", false);
  await account("DELETED", "24 hours 1 minute", false);
  const kept = [await account("PENDING_VERIFICATION", "23 hours 59 minutes", false), await account("DELETED", "400 days", true), await account("ACTIVE", "400 days", true), await account("SUSPENDED", "400 days", true)];
  expect(await run()).toEqual({ ...NOTHING, registrations: 2 });
  expect(await ids("accounts", "account_id")).toEqual(kept.sort());
});

it("removes claim, credential and proof together with the registration, and the address is free", async () => {
  const api = await createApi(db.replica());
  await api.register();
  await db.query("UPDATE identity.accounts SET created_at = now() - interval '25 hours'");
  expect(await run()).toMatchObject({ registrations: 1 });
  for (const table of ["account_email_claims", "password_credentials", "security_action_tokens"]) expect(await db.query(`SELECT 1 FROM identity.${table}`)).toEqual([]);
  await db.query("TRUNCATE identity.rate_limit_attempts");
  expect(await api.register()).toEqual(DONE);
  expect(await api.confirm()).toEqual(DONE);
});

it("removes proofs, finished messages, limits and events after their period, in batches", async () => {
  const owner = await account("ACTIVE", "1 day", true);
  const proof = async (age: string) => { const id = randomUUID(); await db.query("INSERT INTO identity.security_action_tokens (token_id, account_id, purpose, format, token_digest, target_normalized_email, security_version, max_attempts, created_at, expires_at, consumed_at) VALUES ($1, $2, 'EMAIL_VERIFICATION', 'LINK', $3, 'A@B', 1, 5, now() - interval '9 days', now() - $4::interval, now())", [id, owner, randomBytes(32), age]); return id; };
  const message = async (status: string, age: string) => { const id = randomUUID(); await db.query("INSERT INTO identity.outbox_messages (message_id, type, status, next_attempt_at, created_at, expires_at, completed_at) VALUES ($1, 'DISCARDED', $2, now(), now(), now(), now() - $3::interval)", [id, status, age]); return id; };
  const event = async (age: string) => { const id = randomUUID(); await db.query("INSERT INTO identity.security_events (event_id, event_type, outcome, occurred_at) VALUES ($1, 'T', 'SUCCESS', now() - $2::interval)", [id, age]); return id; };
  const limit = async (end: string) => {
    await db.query("INSERT INTO identity.rate_limit_buckets VALUES ('A', $1, now() - interval '2 days', now() + $2::interval, 1)", [randomBytes(32), end]);
    await db.query("INSERT INTO identity.rate_limit_attempts VALUES ('A', $1, '{}', now() + $2::interval)", [randomBytes(32), end]);
  };
  for (let i = 0; i < 5; i++) { await proof("24 hours 1 minute"); await event("90 days 1 minute"); await limit("-1 minute"); }
  for (const status of ["DELIVERED", "FAILED", "EXPIRED", "CANCELLED"]) await message(status, "7 days 1 minute");
  const kept = { proof: await proof("23 hours 59 minutes"), message: await message("DELIVERED", "6 days 23 hours"), event: await event("89 days 23 hours") };
  await limit("1 minute");
  await db.query("INSERT INTO identity.outbox_messages (message_id, type, payload_ciphertext, payload_key_id, payload_nonce, payload_tag, status, next_attempt_at, created_at, expires_at) VALUES ($1, 'DISCARDED', '\\x00', 'k', $2, $3, 'PENDING', now(), now() - interval '90 days', now())", [randomUUID(), Buffer.alloc(12), Buffer.alloc(16)]);

  const reports = await Promise.all([run(2), run(2)]);
  const total = (key: keyof typeof NOTHING) => reports.reduce((sum, report) => sum + report[key], 0);
  expect([total("registrations"), total("proofs"), total("messages"), total("rateLimits"), total("securityEvents")]).toEqual([0, 5, 4, 10, 5]);
  expect(await ids("security_action_tokens", "token_id")).toEqual([kept.proof]);
  expect(await ids("security_events", "event_id")).toEqual([kept.event]);
  expect(await ids("outbox_messages", "message_id")).toContain(kept.message);
  expect(await ids("outbox_messages", "message_id")).toHaveLength(2);
  expect(await db.query("SELECT 1 FROM identity.rate_limit_buckets UNION ALL SELECT 1 FROM identity.rate_limit_attempts")).toHaveLength(2);
  expect(await run()).toEqual(NOTHING);
});

/** Holds the row, starts the cleanup, lets `change` happen under the lock. */
async function duringCleanUp(table: string, change: string) {
  const session = await db.session();
  await session.query(`SELECT 1 FROM identity.${table} FOR UPDATE`);
  const report = run();
  await db.waiting(1);
  await session.query(change);
  await session.query("COMMIT");
  return report;
}
it("keeps an account that is activated while the cleanup waits for it", async () => {
  const id = await account("PENDING_VERIFICATION", "25 hours", false);
  expect(await duringCleanUp("accounts", "UPDATE identity.accounts SET status = 'ACTIVE', activated_at = now()")).toEqual(NOTHING);
  expect(await ids("accounts", "account_id")).toEqual([id]);
});
it("keeps a limit that gets a new attempt while the cleanup waits for it", async () => {
  await db.query("INSERT INTO identity.rate_limit_attempts VALUES ('A', $1, '{}', now() - interval '1 minute')", [randomBytes(32)]);
  expect(await duringCleanUp("rate_limit_attempts", "UPDATE identity.rate_limit_attempts SET expires_at = now() + interval '1 minute'")).toEqual(NOTHING);
  expect(await db.query("SELECT 1 FROM identity.rate_limit_attempts")).toHaveLength(1);
});
it("never disturbs somebody who looks up the address at the same moment", async () => {
  const { unitOfWork } = db.replica();
  for (let round = 0; round < 15; round++) {
    await unitOfWork.run(async (tx) => {
      const now = await tx.now();
      await tx.accounts.createPending({ accountId: randomUUID(), email: { original: "a@b", normalized: "A@B" } as never, passwordHash: "$argon2id$x$x", now, pendingUntil: now });
    });
    await db.query("UPDATE identity.accounts SET created_at = now() - interval '25 hours'");
    const look = async () => { for (let i = 0; i < 15; i++) await unitOfWork.run((tx) => (i % 2 ? tx.accounts.findByEmail("A@B") : tx.accounts.lockByEmail("A@B"))); };
    const [report] = await Promise.all([run(), look(), look(), look(), look()]);
    expect(report.registrations).toBe(1);
  }
});

it.each([0, -1, 1.5, 10_001])("refuses a batch of %s", async (batch) => { await expect(run(batch)).rejects.toThrow(RangeError); });
it("fails with any other role", async () => {
  await account("PENDING_VERIFICATION", "25 hours", false);
  await expect(cleanUp({ connectionString: db.url("runtime") })).rejects.toMatchObject({ code: "42501" });
});

it("removes ended sessions with their tokens, expired devices and old counts after their period", async () => {
  const owner = await account("ACTIVE", "400 days", true);
  const session = async (idleEnd: string) => {
    const [id, root] = [randomUUID(), randomUUID()];
    await db.query("INSERT INTO identity.sessions (session_id, account_id, security_version, primary_method, created_at, last_activity_at, idle_timeout_seconds, idle_expires_at, absolute_expires_at) SELECT $1, $2, 1, 'PASSWORD', t - interval '1 hour', t - interval '1 hour', 1800, t, t + interval '1 hour' FROM (SELECT now() + $3::interval AS t)", [id, owner, idleEnd]);
    await db.query("INSERT INTO identity.refresh_tokens (refresh_token_id, session_id, token_digest, issued_at, consumed_at) VALUES ($1, $2, $3, now(), now())", [root, id, randomBytes(32)]);
    await db.query("INSERT INTO identity.refresh_tokens (refresh_token_id, session_id, token_digest, previous_token_id, issued_at) VALUES ($1, $2, $3, $4, now())", [randomUUID(), id, randomBytes(32), root]);
    return id;
  };
  const device = async (end: string) => {
    const id = randomUUID();
    await db.query("INSERT INTO identity.familiar_devices (device_id, account_id, token_digest, security_version, created_at, last_used_at, expires_at) VALUES ($1, $2, $3, 1, now() - interval '100 days', now() - interval '100 days', now() + $4::interval)", [id, owner, randomBytes(32), end]);
    await db.query("INSERT INTO identity.authentication_lockouts (lockout_id, account_id, category, device_id, updated_at) VALUES ($1, $2, 'PASSWORD', $3, now())", [randomUUID(), owner, id]);
    return id;
  };
  const counted = (scope: string, age: string) => db.query("INSERT INTO identity.rejection_counts VALUES ('T', $1, date_trunc('minute', now()) - $2::interval, 1)", [scope, age]);
  for (const scope of ["A", "B", "C"]) { await session("-30 days -1 minute"); await device("-1 minute"); await counted(scope, "90 days 2 minutes"); }
  const kept = { sessions: [await session("-29 days -23 hours"), await session("20 minutes")], device: await device("1 minute") };
  await counted("A", "89 days");

  const reports = await Promise.all([run(2), run(2)]);
  const total = (key: keyof typeof NOTHING) => reports.reduce((sum, report) => sum + report[key], 0);
  expect([total("sessions"), total("familiarDevices"), total("refusalCounts")]).toEqual([3, 3, 3]);
  expect(await ids("sessions", "session_id")).toEqual(kept.sessions.sort());
  expect(await ids("refresh_tokens", "refresh_token_id")).toHaveLength(4);
  expect(await ids("familiar_devices", "device_id")).toEqual([kept.device]);
  expect(await ids("authentication_lockouts", "device_id")).toEqual([kept.device]);
  expect(await ids("rejection_counts", "scope")).toEqual(["A"]);
  expect(await run()).toEqual(NOTHING);
});
/** Two sessions whose period is over, and a device. Deleting a session runs `body`. */
async function withSlowSessions(body: string, check: () => Promise<void>) {
  const owner = await account("ACTIVE", "400 days", true);
  for (let i = 0; i < 2; i++) await db.query("INSERT INTO identity.sessions (session_id, account_id, security_version, primary_method, created_at, last_activity_at, idle_timeout_seconds, idle_expires_at, absolute_expires_at) SELECT $1, $2, 1, 'PASSWORD', t - interval '1 hour', t - interval '1 hour', 1800, t, t + interval '1 hour' FROM (SELECT now() - interval '31 days' AS t)", [randomUUID(), owner]);
  await db.query("INSERT INTO identity.familiar_devices (device_id, account_id, token_digest, security_version, created_at, last_used_at, expires_at) VALUES ($1, $2, $3, 1, now() - interval '9 days', now() - interval '9 days', now() - interval '1 minute')", [randomUUID(), owner, randomBytes(32)]);
  await db.query(`CREATE FUNCTION identity.test_slow() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN ${body} RETURN OLD; END $$`);
  await db.query("CREATE TRIGGER test_slow BEFORE DELETE ON identity.sessions FOR EACH ROW EXECUTE FUNCTION identity.test_slow()");
  try { await check(); } finally { await db.query("DROP FUNCTION identity.test_slow() CASCADE"); }
}
it("halves a batch that takes too long, because the next run would meet the same rows", () => withSlowSessions("PERFORM pg_sleep(2.5);", async () => {
  expect(await run(2)).toEqual({ ...NOTHING, sessions: 2, familiarDevices: 1 });
}), 30_000);
it("says so when even one row takes too long, and cleans the other tables", () => withSlowSessions("PERFORM pg_sleep(4.5);", async () => {
  await expect(run(1)).rejects.toMatchObject({ reason: "DATABASE_UNAVAILABLE" });
  expect([(await ids("sessions", "session_id")).length, await ids("familiar_devices", "device_id")]).toEqual([2, []]);
}), 30_000);
it("does not try ever smaller batches against a lock", () => withSlowSessions("", async () => {
  const other = await db.session();
  await other.query("SELECT 1 FROM identity.sessions FOR UPDATE");
  await expect(run()).rejects.toMatchObject({ reason: "CONTENTION" });
  await other.query("COMMIT");
  expect(await ids("familiar_devices", "device_id")).toEqual([]);
}), 20_000);
it("cleans the other tables when one fails, and still fails", () => withSlowSessions("RAISE EXCEPTION 'no';", async () => {
  await expect(run()).rejects.toMatchObject({ name: "IdentityDatabaseError" });
  expect([await ids("sessions", "session_id"), await ids("familiar_devices", "device_id")]).toEqual([[expect.any(String), expect.any(String)], []]);
}));
it("stops at once when the database is away", async () => {
  const url = new URL(db.url("maintenance"));
  url.port = "1";
  await expect(cleanUp({ connectionString: url.href })).rejects.toMatchObject({ reason: "DATABASE_UNAVAILABLE" });
});
it("keeps a device that is renewed while the cleanup waits for it", async () => {
  const owner = await account("ACTIVE", "1 day", true);
  await db.query("INSERT INTO identity.familiar_devices (device_id, account_id, token_digest, security_version, created_at, last_used_at, expires_at) VALUES ($1, $2, $3, 1, now() - interval '9 days', now(), now() - interval '1 minute')", [randomUUID(), owner, randomBytes(32)]);
  expect(await duringCleanUp("familiar_devices", "UPDATE identity.familiar_devices SET expires_at = now() + interval '1 day'")).toEqual(NOTHING);
  expect(await ids("familiar_devices", "device_id")).toHaveLength(1);
});
