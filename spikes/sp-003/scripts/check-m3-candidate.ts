// Evidence for M3 Checkpoint A (A4, A6): applies sql/m3-candidate.sql to an M2 database and tries to break it.
// That database holds 1,000 accounts and one message, but no claims, credentials or proofs. CI does not run this; M3.1 moves it into the tests.
// Usage: SPIKE_ADMIN_URL=postgresql://... node scripts/check-m3-candidate.ts
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { setTimeout as sleep } from "node:timers/promises";
import pg from "pg";

const adminUrl = process.env["SPIKE_ADMIN_URL"];
if (!adminUrl) throw new Error("Set SPIKE_ADMIN_URL to a disposable PostgreSQL 18 superuser URL");
if (!["localhost", "127.0.0.1", "[::1]"].includes(new URL(adminUrl).hostname)) throw new Error("refusing to create databases on another machine");
const name = `m3_candidate_${randomUUID().replaceAll("-", "")}`;
const url = new URL(adminUrl);
url.pathname = `/${name}`;
const read = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");
const connect = async (connectionString: string) => { const client = new pg.Client({ connectionString }); await client.connect(); return client; };
const pass = (what: string) => { console.log(`ok   ${what}`); };

const TOUCH = `UPDATE identity.sessions s SET last_activity_at = clock_timestamp(),
    idle_expires_at = least(clock_timestamp() + s.idle_timeout_seconds * interval '1 second', s.absolute_expires_at)
  FROM identity.accounts a WHERE s.session_id = $1 AND a.account_id = s.account_id AND a.status = 'ACTIVE'
   AND a.security_version = s.security_version AND s.revoked_at IS NULL AND s.idle_expires_at > clock_timestamp()`;

const admin = await connect(adminUrl);
await admin.query(`CREATE DATABASE ${name}`);
const [a, b, watcher] = await Promise.all([connect(url.href), connect(url.href), connect(url.href)]);
try {
  await a.query("CREATE SCHEMA identity");
  await a.query(read("../../../packages/identity-prisma/prisma/migrations/20270101000000_registration/migration.sql"));
  const { rows } = await a.query<{ account_id: string }>(`INSERT INTO identity.accounts (account_id, status, created_at, updated_at, activated_at)
    SELECT gen_random_uuid(), 'ACTIVE', now(), now(), now() FROM generate_series(1, 1000) RETURNING account_id`);
  const account = (index: number) => rows[index]?.account_id ?? "";
  await a.query(`INSERT INTO identity.outbox_messages (message_id, type, status, next_attempt_at, created_at, expires_at, completed_at)
    VALUES (gen_random_uuid(), 'DISCARDED', 'DELIVERED', now(), now(), now(), now())`);
  const snapshot = async () => (await a.query<{ h: string }>("SELECT md5(string_agg(x::text, '' ORDER BY x::text)) AS h FROM identity.accounts x")).rows[0]?.h;
  const before = await snapshot();
  await a.query(read("../sql/m3-candidate.sql"));
  assert.equal(await snapshot(), before);
  pass("applies to an M2 database with accounts, which stay unchanged");

  // A foreign key without a full index makes every delete of its parent scan the table. A partial index does not help.
  const uncovered = await a.query<{ conname: string }>(`SELECT c.conname FROM pg_constraint c
    WHERE c.contype = 'f' AND c.connamespace = 'identity'::regnamespace AND NOT EXISTS (
      SELECT 1 FROM pg_index i WHERE i.indrelid = c.conrelid AND i.indpred IS NULL AND i.indisvalid AND i.indkey[0] = ANY (c.conkey))`);
  assert.deepEqual(uncovered.rows, []);
  pass("every foreign key has a full index that starts with one of its columns");

  const session = async (owner: string, idle = "30 minutes") => (await a.query<{ session_id: string }>(`INSERT INTO identity.sessions
    (session_id, account_id, security_version, primary_method, created_at, last_activity_at, idle_timeout_seconds, idle_expires_at, absolute_expires_at)
    VALUES (gen_random_uuid(), $1, 1, 'PASSWORD', now(), now(), 1800, now() + $2::interval, now() + interval '24 hours') RETURNING session_id`, [owner, idle])).rows[0]?.session_id ?? "";
  const token = async (sessionId: string, previous: string | null, used: boolean) => {
    const id = randomUUID();
    await a.query(`INSERT INTO identity.refresh_tokens (refresh_token_id, session_id, token_digest, previous_token_id, issued_at, consumed_at)
      VALUES ($1::uuid, $2, sha256($1::uuid::text::bytea), $3, now(), CASE WHEN $4 THEN now() END)`, [id, sessionId, previous, used]);
    return id;
  };
  const refused = async (what: string, constraint: string, work: () => Promise<unknown>) => {
    await assert.rejects(work, (error: pg.DatabaseError) => { assert.equal(error.constraint, constraint); return true; });
    pass(`refused: ${what}`);
  };
  const [first, second] = [await session(account(0)), await session(account(0))];
  const root = await token(first, null, true);
  const current = await token(first, root, false);
  await token(second, null, true);
  await refused("second current token", "refresh_tokens_one_current_key", () => token(first, current, false));
  await refused("second root", "refresh_tokens_one_root_key", () => token(first, null, true));
  await refused("predecessor of another session", "refresh_tokens_same_family_fkey", () => token(second, current, false));
  await refused("two successors", "refresh_tokens_previous_key", () => token(first, root, true));
  await a.query("DELETE FROM identity.sessions WHERE session_id = $1", [first]);
  assert.equal((await a.query("SELECT 1 FROM identity.refresh_tokens WHERE session_id = $1", [first])).rowCount, 0);
  pass("deleting a session removes its whole chain");

  const device = randomUUID();
  await a.query("INSERT INTO identity.familiar_devices VALUES ($1, $2, sha256('d'), 1, now(), now() + interval '90 days')", [device, account(0)]);
  const counter = (owner: string, deviceId: string | null) => a.query(`INSERT INTO identity.authentication_lockouts (lockout_id, account_id, category, device_id, updated_at)
    VALUES (gen_random_uuid(), $1, 'PASSWORD', $2, now())`, [owner, deviceId]);
  await counter(account(0), null);
  await counter(account(0), device);
  await refused("second general counter", "authentication_lockouts_counter_key", () => counter(account(0), null));
  await refused("counter for a device of another account", "authentication_lockouts_device_fkey", () => counter(account(1), device));
  await a.query("DELETE FROM identity.familiar_devices WHERE device_id = $1", [device]);
  assert.deepEqual((await a.query("SELECT device_id FROM identity.authentication_lockouts WHERE account_id = $1", [account(0)])).rows, [{ device_id: null }]);
  pass("deleting a device removes only its counter");

  /** Holds the session row in `a` while `b` records activity. Returns how many sessions `b` extended. */
  const race = async (sessionId: string, lockFirst: boolean, change: () => Promise<unknown>, holdMs = 0) => {
    await a.query("BEGIN");
    await change();
    await b.query("BEGIN");
    const activity = (async () => {
      if (lockFirst) await b.query("SELECT 1 FROM identity.sessions WHERE session_id = $1 FOR UPDATE", [sessionId]);
      return (await b.query(TOUCH, [sessionId])).rowCount;
    })();
    while ((await watcher.query("SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'")).rowCount === 0) await sleep(5);
    await sleep(holdMs);
    await a.query("COMMIT");
    const extended = await activity;
    await b.query("COMMIT");
    return extended;
  };
  for (const lockFirst of [false, true]) {
    const how = lockFirst ? "lock, then decide" : "one statement";
    const revoked = await session(account(2));
    assert.equal(await race(revoked, lockFirst, () => a.query("UPDATE identity.sessions SET revoked_at = now(), revoked_reason = 'LOGOUT' WHERE session_id = $1", [revoked])), 0);
    pass(`${how}: a session revoked during the wait is not extended`);
    const expired = await session(account(3), "500 milliseconds");
    const extended = await race(expired, lockFirst, () => a.query("SELECT 1 FROM identity.sessions WHERE session_id = $1 FOR UPDATE", [expired]), 700);
    // The trap: PostgreSQL checks the condition again only when the row was changed, not when it was only locked.
    assert.equal(extended, lockFirst ? 0 : 1);
    pass(`${how}: a session that expired during the wait is ${lockFirst ? "not extended" : "REVIVED, so this form must not be used"}`);
  }
} finally {
  await Promise.allSettled([a.end(), b.end(), watcher.end()]);
  await admin.query(`DROP DATABASE ${name} WITH (FORCE)`);
  await admin.end();
}
