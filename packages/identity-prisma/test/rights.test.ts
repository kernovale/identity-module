import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createPersistence } from "../src/index.js";
import type { Role } from "./server.js";
import { admin, bootstrap, roleName, urlFor } from "./server.js";
import { createApi, createDatabase, server, type TestDatabase } from "./support.js";

let db: TestDatabase;
beforeAll(async () => { db = await createDatabase(); });
afterAll(() => db.close());

const allowed = (role: Role, sql: string) => expect(db.query(sql, [], role)).resolves.toBeDefined();
const denied = (role: Role, sql: string) => expect(db.query(sql, [], role)).rejects.toMatchObject({ code: "42501" });

describe("runtime", () => {
  it.each(["accounts", "account_email_claims", "password_credentials", "security_action_tokens", "roles", "permissions", "account_roles", "role_permissions",
    "rate_limit_buckets", "rate_limit_attempts", "security_events", "outbox_messages",
    "sessions", "refresh_tokens", "familiar_devices", "authentication_lockouts", "rejection_counts"])("reads %s", (table) => allowed("runtime", `SELECT * FROM identity.${table}`));

  it.each([
    "SELECT * FROM identity.authorization_gate", "SELECT * FROM identity.authorization_gate FOR UPDATE", "SELECT * FROM identity._prisma_migrations",
    "DELETE FROM identity.accounts", "DELETE FROM identity.security_action_tokens", "DELETE FROM identity.outbox_messages", "DELETE FROM identity.rate_limit_buckets", "DELETE FROM identity.rate_limit_attempts",
    "DELETE FROM identity.sessions", "DELETE FROM identity.refresh_tokens", "DELETE FROM identity.authentication_lockouts", "DELETE FROM identity.rejection_counts",
    "UPDATE identity.security_events SET outcome = 'SUCCESS'", "DELETE FROM identity.security_events",
    "UPDATE identity.account_roles SET assigned_at = now()", "DELETE FROM identity.account_roles",
    "UPDATE identity.roles SET is_default = true", "UPDATE identity.roles SET name = 'x'", "INSERT INTO identity.roles (role_id) VALUES (gen_random_uuid())", "DELETE FROM identity.roles",
    "INSERT INTO identity.role_permissions (role_id) VALUES (gen_random_uuid())", "DELETE FROM identity.role_permissions",
    "INSERT INTO identity.permissions (code) VALUES ('a.b.c')", "UPDATE identity.permissions SET status = 'ACTIVE'",
    "TRUNCATE identity.accounts", "CREATE TABLE identity.extra (id int)", "ALTER TABLE identity.accounts ADD COLUMN x int", "DROP TABLE identity.accounts",
  ])("may not: %s", (sql) => denied("runtime", sql));
});

describe("maintenance", () => {
  it.each(["DELETE FROM identity.sessions WHERE idle_expires_at < now()", "DELETE FROM identity.familiar_devices WHERE expires_at < now()", "DELETE FROM identity.rejection_counts WHERE minute < now()"])("may: %s", (sql) => allowed("maintenance", sql));
  it.each([
    "SELECT password_hash FROM identity.password_credentials", "SELECT normalized_email FROM identity.account_email_claims", "SELECT status FROM identity.accounts",
    "SELECT token_digest FROM identity.security_action_tokens", "SELECT payload_ciphertext FROM identity.outbox_messages", "SELECT metadata FROM identity.security_events",
    "SELECT attempted_at FROM identity.rate_limit_attempts", "UPDATE identity.accounts SET activated_at = NULL", "INSERT INTO identity.security_events (event_id) VALUES (gen_random_uuid())",
    "DELETE FROM identity.password_credentials", "DELETE FROM identity.roles",
    "SELECT account_id FROM identity.sessions", "SELECT device_name FROM identity.sessions", "UPDATE identity.sessions SET revoked_at = now()", "SELECT token_digest FROM identity.familiar_devices", "SELECT account_id FROM identity.familiar_devices",
    "SELECT refresh_token_id FROM identity.refresh_tokens", "DELETE FROM identity.refresh_tokens", "SELECT lock_level FROM identity.authentication_lockouts", "DELETE FROM identity.authentication_lockouts", "SELECT count FROM identity.rejection_counts", "SELECT * FROM identity.authorization_gate",
  ])("may not: %s", (sql) => denied("maintenance", sql));
});

it.each(["SELECT * FROM identity.accounts", "SELECT * FROM identity.authorization_gate FOR UPDATE", "CREATE TABLE identity.x (id int)"])("the product role may not: %s", (sql) => denied("product", sql));

describe("startup check", () => {
  const problems = async (url: string) => {
    const persistence = createPersistence({ connectionString: url });
    try { return await persistence.check.check(); } finally { await persistence.close(); }
  };
  it("accepts the runtime role", async () => { expect(await problems(db.url("runtime"))).toEqual([]); });
  it.each(["admin", "migrator"] as const)("refuses to run as %s", async (role) => {
    expect(await problems(db.url(role))).toEqual([{ path: "database.role", reason: "INVALID" }]);
  });
  it("refuses a role that can become the owner of the tables", async () => {
    const name = `${server.id}_hidden`;
    await admin(`CREATE ROLE ${name} LOGIN PASSWORD '${server.password}' IN ROLE ${roleName(server, "runtime")}`);
    try {
      const url = new URL(db.url("runtime"));
      url.username = name;
      expect(await problems(url.href)).toEqual([]);
      await admin(`GRANT ${roleName(server, "migrator")} TO ${name} WITH INHERIT FALSE`);
      expect(await problems(url.href)).toEqual([{ path: "database.role", reason: "INVALID" }]);
    } finally {
      await admin(`DROP ROLE ${name}`);
    }
  });
  it("refuses a role without rights", async () => { expect(await problems(db.url("product"))).toEqual([{ path: "database", reason: "NOT_READY" }]); });
  it("refuses a database that is not migrated", async () => {
    const name = `${server.id}_bare`;
    await bootstrap(server, name);
    try { expect(await problems(urlFor(server, "runtime", name))).toEqual([{ path: "database", reason: "NOT_READY" }]); } finally { await admin(`DROP DATABASE ${name} WITH (FORCE)`); }
  });
  it("stops createIdentity", async () => {
    await expect(createApi(db.replica(db.url("migrator")))).rejects.toMatchObject({ name: "IdentityConfigurationError", problems: [{ path: "database.role", reason: "INVALID" }] });
  });
});

it("refuses a database of M2, which has no sessions, and a role that may erase evidence", async () => {
  const other = await createDatabase();
  const problems = async () => {
    const persistence = createPersistence({ connectionString: other.url("runtime") });
    try { return await persistence.check.check(); } finally { await persistence.close(); }
  };
  try {
    for (const table of ["sessions", "refresh_tokens", "authentication_lockouts"]) {
      await other.query(`GRANT DELETE ON identity.${table} TO ${roleName(server, "runtime")}`);
      expect(await problems()).toEqual([{ path: "database.role", reason: "INVALID" }]);
      await other.query(`REVOKE DELETE ON identity.${table} FROM ${roleName(server, "runtime")}`);
    }
    expect(await problems()).toEqual([]);
    await other.query("DROP TABLE identity.refresh_tokens, identity.sessions");
    expect(await problems()).toEqual([{ path: "database", reason: "NOT_READY" }]);
  } finally {
    await other.close();
  }
});

describe("constraints", () => {
  const account = async (status = "PENDING_VERIFICATION", activated = "NULL") => {
    const id = randomUUID();
    await db.query(`INSERT INTO identity.accounts (account_id, status, created_at, updated_at, activated_at, deleted_at) VALUES ($1, $2, now(), now(), ${activated}, CASE WHEN $2 = 'DELETED' THEN now() END)`, [id, status]);
    return id;
  };
  const violates = (constraint: string, sql: string, values: unknown[] = []) => expect(db.query(sql, values)).rejects.toMatchObject({ constraint });
  const token = "INSERT INTO identity.security_action_tokens (token_id, account_id, purpose, format, token_digest, key_id, target_normalized_email, security_version, max_attempts, created_at, expires_at) VALUES (gen_random_uuid(), $1, 'EMAIL_VERIFICATION', $2, $3, $4, 'A@B', 1, 5, now(), now() + interval '1 hour')";

  it("ties activated_at to the status", async () => {
    await expect(account("ACTIVE")).rejects.toMatchObject({ constraint: "accounts_activated_check" });
    await expect(account("SUSPENDED")).rejects.toMatchObject({ constraint: "accounts_activated_check" });
    await expect(account("PENDING_VERIFICATION", "now()")).rejects.toMatchObject({ constraint: "accounts_activated_check" });
    await expect(account("DELETED")).resolves.toBeDefined();
    await expect(account("DELETED", "now()")).resolves.toBeDefined();
  });
  it("lets a claim be verified or expiring, never both or neither", async () => {
    const sql = (verified: string, expires: string) => `INSERT INTO identity.account_email_claims (normalized_email, original_email, account_id, claim_type, created_at, verified_at, expires_at) VALUES ('A@B.TEST', 'a@b.test', $1, 'CURRENT', now(), ${verified}, ${expires})`;
    const id = await account();
    await violates("account_email_claims_verified_check", sql("NULL", "NULL"), [id]);
    await violates("account_email_claims_verified_check", sql("now()", "now()"), [id]);
  });
  it("stores addresses only in their normalized form", async () => {
    await violates("account_email_claims_normalized_check", "INSERT INTO identity.account_email_claims VALUES ('a@b.test', 'a@b.test', $1, 'CURRENT', NULL, now(), now())", [await account()]);
  });
  it("allows one open proof per account, and a link digest only once", async () => {
    const [first, second] = [await account(), await account()];
    await db.query(token, [first, "LINK", Buffer.alloc(32, 1), null]);
    await violates("security_action_tokens_one_live_key", token, [first, "LINK", Buffer.alloc(32, 2), null]);
    await violates("security_action_tokens_link_digest_key", token, [second, "LINK", Buffer.alloc(32, 1), null]);
    await violates("security_action_tokens_format_check", token, [second, "OTP", Buffer.alloc(32, 3), null]);
    await violates("security_action_tokens_attempts_check", "UPDATE identity.security_action_tokens SET attempt_count = 6");
  });
  it("accepts only Argon2id hashes", async () => {
    await violates("password_credentials_phc_check", "INSERT INTO identity.password_credentials VALUES ($1, 'plaintext', 1, now())", [await account()]);
  });
  it("removes the payload of a finished message and stores only fixed error codes", async () => {
    await db.query("INSERT INTO identity.outbox_messages (message_id, type, payload_ciphertext, payload_key_id, payload_nonce, payload_tag, status, next_attempt_at, created_at, expires_at) VALUES (gen_random_uuid(), 'DISCARDED', '\\x00', 'k', $1, $2, 'PENDING', now(), now(), now())", [Buffer.alloc(12), Buffer.alloc(16)]);
    await violates("outbox_messages_payload_check", "UPDATE identity.outbox_messages SET status = 'DELIVERED', completed_at = now()");
    await violates("outbox_messages_error_check", "UPDATE identity.outbox_messages SET last_error = '550 no such user a@b.test'");
    await violates("outbox_messages_type_check", "UPDATE identity.outbox_messages SET type = 'OTHER'");
  });
  it("keeps one refresh family per session, in one chain", async () => {
    const owner = await account("ACTIVE", "now()");
    const session = async () => {
      const id = randomUUID();
      await db.query("INSERT INTO identity.sessions (session_id, account_id, security_version, primary_method, created_at, last_activity_at, idle_timeout_seconds, idle_expires_at, absolute_expires_at) VALUES ($1, $2, 1, 'PASSWORD', now(), now(), 1800, now() + interval '30 minutes', now() + interval '1 day')", [id, owner]);
      return id;
    };
    const insert = "INSERT INTO identity.refresh_tokens (refresh_token_id, session_id, token_digest, previous_token_id, issued_at, consumed_at) VALUES ($1, $2, $3, $4, now(), CASE WHEN $5 THEN now() END)";
    const values = (sessionId: string, byte: number, previous: string | null, used: boolean) => [randomUUID(), sessionId, Buffer.alloc(32, byte), previous, used];
    const [one, two] = [await session(), await session()];
    const root = values(one, 1, null, true);
    await db.query(insert, root);
    await violates("refresh_tokens_one_root_key", insert, values(one, 2, null, true));
    await violates("refresh_tokens_same_family_fkey", insert, values(two, 3, String(root[0]), false));
    await db.query(insert, values(one, 4, String(root[0]), false));
    await violates("refresh_tokens_previous_key", insert, values(one, 5, String(root[0]), true));
    await violates("refresh_tokens_digest_key", insert, values(two, 1, null, false));
    await violates("refresh_tokens_one_current_key", "UPDATE identity.refresh_tokens SET consumed_at = NULL");
    await violates("sessions_revoked_check", "UPDATE identity.sessions SET revoked_at = now()");
    await violates("sessions_reason_check", "UPDATE identity.sessions SET revoked_at = now(), revoked_reason = 'OTHER'");
    await violates("sessions_deadline_check", "UPDATE identity.sessions SET idle_expires_at = absolute_expires_at + interval '1 second'");
    await violates("sessions_method_check", "UPDATE identity.sessions SET primary_method = 'GOOGLE'");
  });
  it("allows one general counter per account, and a device counter only for an own device", async () => {
    const [owner, other, device] = [await account("ACTIVE", "now()"), await account("ACTIVE", "now()"), randomUUID()];
    await db.query("INSERT INTO identity.familiar_devices VALUES ($1, $2, $3, 1, now(), now(), now() + interval '1 day')", [device, owner, Buffer.alloc(32, 7)]);
    const counter = "INSERT INTO identity.authentication_lockouts (lockout_id, account_id, category, device_id, updated_at) VALUES (gen_random_uuid(), $1, 'PASSWORD', $2, now())";
    await db.query(counter, [owner, null]);
    await db.query(counter, [owner, device]);
    await violates("authentication_lockouts_counter_key", counter, [owner, null]);
    await violates("authentication_lockouts_device_fkey", counter, [other, device]);
    await violates("authentication_lockouts_failures_check", "UPDATE identity.authentication_lockouts SET recent_failures = array_fill(now(), ARRAY[5])");
    await violates("authentication_lockouts_level_check", "UPDATE identity.authentication_lockouts SET lock_level = 6");
    await violates("rejection_counts_name_check", "INSERT INTO identity.rejection_counts VALUES ('RATE_LIMIT_EXCEEDED', 'owner@example.test', now(), 1)");
  });
  it("keeps exactly one gate row", async () => {
    await violates("authorization_gate_pkey", "INSERT INTO identity.authorization_gate VALUES (true)");
    await violates("authorization_gate_singleton_check", "INSERT INTO identity.authorization_gate VALUES (false)");
  });
  it("stores events without an account", async () => {
    await expect(db.query("INSERT INTO identity.security_events (event_id, event_type, outcome, occurred_at) VALUES (gen_random_uuid(), 'RATE_LIMIT_EXCEEDED', 'FAILURE', now())", [], "runtime")).resolves.toBeDefined();
  });
});
