import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { clear, codeMode, createApi, createDatabase, DONE, EMAIL, FAILED, INVALID, KEY, PASSWORD, type Api, type TestDatabase } from "./support.js";

let db: TestDatabase;
let api: Api;
beforeAll(async () => { db = await createDatabase(); });
beforeEach(async () => { await clear(db); api = await createApi(db.replica()); });
afterEach(async () => { await db.endSessions(); await db.closeReplicas(); });
afterAll(() => db.close());

const account = async () => (await db.query("SELECT a.status, a.activated_at, a.deleted_at, c.original_email, c.normalized_email, c.verified_at, c.expires_at - c.created_at = interval '24 hours' AS day FROM identity.accounts a LEFT JOIN identity.account_email_claims c USING (account_id) ORDER BY a.created_at"));
const events = async () => (await db.query<{ e: string }>("SELECT concat_ws(' ', event_type, outcome, metadata->>'reason') AS e FROM identity.security_events ORDER BY occurred_at, event_type")).map((row) => row.e);
const messages = async () => (await db.query<{ m: string }>("SELECT type || ' ' || status AS m FROM identity.outbox_messages ORDER BY created_at")).map((row) => row.m);

it("stores a registration and its activation completely", async () => {
  expect(await api.register()).toEqual(DONE);
  expect(await account()).toEqual([{ status: "PENDING_VERIFICATION", activated_at: null, deleted_at: null, original_email: EMAIL, normalized_email: KEY, verified_at: null, day: true }]);
  expect(await db.query("SELECT format, key_id, target_normalized_email, attempt_count, max_attempts, expires_at - created_at = interval '1 hour' AS hour FROM identity.security_action_tokens"))
    .toEqual([{ format: "LINK", key_id: null, target_normalized_email: KEY, attempt_count: 0, max_attempts: 5, hour: true }]);
  expect(await db.query("SELECT m.type, m.status, m.expires_at = t.expires_at AS same_end, payload_key_id FROM identity.outbox_messages m JOIN identity.security_action_tokens t ON t.token_id = m.correlation_id"))
    .toEqual([{ type: "EMAIL_VERIFICATION", status: "PENDING", same_end: true, payload_key_id: "k1" }]);

  expect(await api.confirm("wrong password here")).toEqual(FAILED);
  expect(await api.confirm()).toEqual(DONE);
  expect(await account()).toMatchObject([{ status: "ACTIVE", activated_at: expect.any(Date) as Date, verified_at: expect.any(Date) as Date, day: null }]);
  expect(await messages()).toEqual(["EMAIL_VERIFICATION CANCELLED"]);
  expect(await db.query("SELECT attempt_count, consumed_at IS NOT NULL AS used FROM identity.security_action_tokens")).toEqual([{ attempt_count: 2, used: true }]);
  expect(await events()).toEqual(["ACCOUNT_REGISTERED SUCCESS", "EMAIL_VERIFICATION_REQUESTED SUCCESS", "EMAIL_VERIFICATION_COMPLETED FAILURE WRONG_PASSWORD", "ACCOUNT_ACTIVATED SUCCESS", "EMAIL_VERIFICATION_COMPLETED SUCCESS"]);
  expect(await api.confirm()).toEqual(INVALID);
});

it("replaces proof and message on resend, and the credential on restart", async () => {
  await api.register();
  const first = api.secret();
  await db.query("UPDATE identity.rate_limit_attempts SET attempted_at = ARRAY(SELECT t - interval '60 seconds' FROM unnest(attempted_at) t)");
  expect(await api.resend()).toEqual(DONE);
  expect(await messages()).toEqual(["EMAIL_VERIFICATION CANCELLED", "EMAIL_VERIFICATION PENDING"]);
  expect(await api.confirm(PASSWORD, first)).toEqual(INVALID);
  expect(await api.restart("another fine passphrase")).toEqual(DONE);
  expect(await db.query("SELECT revision FROM identity.password_credentials")).toEqual([{ revision: 2 }]);
});

it("activates with a code and stores its key ID", async () => {
  api = await createApi(db.replica(), codeMode);
  await api.register();
  expect(await api.confirmCode(PASSWORD, api.secret() === "000000" ? "000001" : "000000")).toEqual(INVALID);
  expect(await db.query("SELECT format, key_id, attempt_count FROM identity.security_action_tokens")).toEqual([{ format: "OTP", key_id: "c1", attempt_count: 1 }]);
  expect(await api.confirmCode()).toEqual(DONE);
});

it("reclaims an expired registration in one step", async () => {
  await api.register(EMAIL, "chosen by a stranger");
  const old = api.secret();
  await db.query("UPDATE identity.account_email_claims SET expires_at = now() - interval '1 second'");
  await db.query("TRUNCATE identity.rate_limit_attempts");
  expect(await api.register()).toEqual(DONE);
  expect(await account()).toMatchObject([{ status: "DELETED", normalized_email: null, activated_at: null }, { status: "PENDING_VERIFICATION", normalized_email: KEY }]);
  expect(await messages()).toEqual(["EMAIL_VERIFICATION CANCELLED", "EMAIL_VERIFICATION PENDING"]);
  expect(await db.query("SELECT 1 FROM identity.password_credentials")).toHaveLength(1);
  expect(await api.confirm(PASSWORD, old)).toEqual(INVALID);
  expect(await api.confirm()).toEqual(DONE);
});

describe("one transaction", () => {
  it.each(["security_events", "outbox_messages", "password_credentials"])("leaves nothing behind when writing %s fails", async (table) => {
    await db.query(`ALTER TABLE identity.${table} ADD CONSTRAINT broken CHECK (false) NOT VALID`);
    try {
      await expect(api.register()).rejects.toMatchObject({ name: "IdentityDatabaseError", code: "23514" });
      for (const name of ["accounts", "account_email_claims", "password_credentials", "security_action_tokens", "security_events", "outbox_messages"]) {
        expect(await db.query(`SELECT 1 FROM identity.${name}`), name).toEqual([]);
      }
    } finally {
      await db.query(`ALTER TABLE identity.${table} DROP CONSTRAINT broken`);
    }
  });
  it("activates nothing when the last step fails, and the proof still works", async () => {
    await api.register();
    await db.query("ALTER TABLE identity.security_events ADD CONSTRAINT broken CHECK (event_type <> 'ACCOUNT_ACTIVATED') NOT VALID");
    await expect(api.confirm()).rejects.toMatchObject({ code: "23514", constraint: "broken" });
    await db.query("ALTER TABLE identity.security_events DROP CONSTRAINT broken");
    expect(await account()).toMatchObject([{ status: "PENDING_VERIFICATION", verified_at: null }]);
    expect(await messages()).toEqual(["EMAIL_VERIFICATION PENDING"]);
    expect(await api.confirm()).toEqual(DONE);
  });
});
