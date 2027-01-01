import { randomUUID } from "node:crypto";
import { PrismaPg } from "@prisma/adapter-pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { PrismaClient } from "../identity/generated/client.ts";
import { createTestDatabase, deployIdentity, deployProduct, type TestDatabase } from "../support/db.ts";

let db: TestDatabase;
let client: PrismaClient;
const NOW = new Date("2027-01-01T00:00:00Z");
beforeAll(async () => {
  db = await createTestDatabase();
  await deployProduct(db);
  await deployIdentity(db);
  // No schema option on purpose: qualified models must not depend on search_path.
  client = new PrismaClient({ adapter: new PrismaPg({ connectionString: db.url("runtime") }) });
});
afterAll(async () => {
  await client.$disconnect();
  await db.drop();
});

const account = (account_id: string) => ({ account_id, status: "ACTIVE", created_at: NOW, updated_at: NOW });

describe("runtime client with the least-privilege role", () => {
  it("reads and writes identity tables", async () => {
    const id = randomUUID();
    await client.accounts.create({ data: account(id) });
    expect(await client.accounts.findUnique({ where: { account_id: id } })).toMatchObject({ status: "ACTIVE", security_version: 1 });
  });

  it("rolls back an interactive transaction", async () => {
    const id = randomUUID();
    await expect(client.$transaction(async (tx) => {
      await tx.accounts.create({ data: account(id) });
      throw new Error("abort");
    })).rejects.toThrow("abort");
    expect(await client.accounts.findUnique({ where: { account_id: id } })).toBeNull();
  });

  it("keeps the default namespace pointed at the product, so raw SQL must be qualified", async () => {
    await expect(client.$queryRaw`SELECT 1 FROM accounts`).rejects.toMatchObject({ code: "P2010" });
    await expect(client.$queryRaw`SELECT 1 FROM identity.accounts`).resolves.toBeDefined();
  });

  it("returns every history row through the corrected relation", async () => {
    const accountId = randomUUID();
    const sessionId = randomUUID();
    const first = randomUUID();
    await client.accounts.create({ data: account(accountId) });
    await client.sessions.create({ data: {
      session_id: sessionId, account_id: accountId, security_version: 1, primary_method: "PASSWORD", created_at: NOW,
      last_activity_at: NOW, idle_timeout_seconds: 1800, idle_expires_at: new Date(+NOW + 1.8e6), absolute_expires_at: new Date(+NOW + 8.64e7) } });
    await client.refresh_tokens.create({ data: { refresh_token_id: first, session_id: sessionId, token_digest: new Uint8Array(32).fill(1), issued_at: NOW, consumed_at: NOW } });
    await client.refresh_tokens.create({ data: { refresh_token_id: randomUUID(), session_id: sessionId, previous_token_id: first, token_digest: new Uint8Array(32).fill(2), issued_at: NOW } });
    expect(await client.refresh_tokens.count({ where: { session_id: sessionId } })).toBe(2);
    const loaded = await client.sessions.findUnique({ where: { session_id: sessionId }, include: { refresh_tokens: true } });
    expect(loaded?.refresh_tokens).toHaveLength(2);
  });
});

it("KNOWN HAZARD: a partial unique key is not safe as a findUnique selector", async () => {
  const [accountId, sessionId, first] = [randomUUID(), randomUUID(), randomUUID()];
  await client.accounts.create({ data: account(accountId) });
  await client.sessions.create({ data: {
    session_id: sessionId, account_id: accountId, security_version: 1, primary_method: "PASSWORD", created_at: NOW, last_activity_at: NOW,
    idle_timeout_seconds: 60, idle_expires_at: new Date(+NOW + 60_000), absolute_expires_at: new Date(+NOW + 60_000) } });
  await client.refresh_tokens.create({ data: { refresh_token_id: first, session_id: sessionId, token_digest: new Uint8Array(32).fill(7), issued_at: NOW, consumed_at: NOW } });
  // The index covers current tokens only, yet the client returns a consumed one.
  expect((await client.refresh_tokens.findUnique({ where: { session_id: sessionId } }))?.consumed_at).toEqual(NOW);
});

describe("privileges", () => {
  const denied = { code: "42501" };
  it.each([
    ["runtime", "CREATE TABLE identity.x (id int)"],
    ["runtime", "ALTER TABLE identity.accounts ADD COLUMN x int"],
    ["runtime", "DROP TABLE identity.accounts"],
    ["runtime", "TRUNCATE identity.accounts CASCADE"],
    ["runtime", "SELECT * FROM identity._prisma_migrations"],
    ["runtime", "UPDATE identity.security_events SET outcome = 'SUCCESS'"],
    ["runtime", "DELETE FROM identity.security_events"],
    ["runtime", "DELETE FROM identity.accounts"],
    ["runtime", "DELETE FROM identity.sessions"],
    ["runtime", "DELETE FROM identity.refresh_tokens"],
    ["runtime", "INSERT INTO identity.permissions VALUES (gen_random_uuid(), 'a.b.c', 'ACTIVE', null, now(), now())"],
    ["runtime", "INSERT INTO identity.authorization_gate VALUES (true)"],
    ["runtime", "DELETE FROM identity.authorization_gate"],
    ["product", "SELECT * FROM identity.authorization_gate"],
    ["runtime", "INSERT INTO identity.roles (role_id, code, type, protected, status, name, created_at, updated_at) VALUES (gen_random_uuid(), 'X', 'SYSTEM', true, 'ACTIVE', 'x', now(), now())"],
    ["runtime", "UPDATE identity.roles SET protected = false"],
    ["runtime", "UPDATE identity.roles SET code = 'Y'"],
    ["runtime", "SELECT * FROM public.goals"],
    ["runtime", "CREATE TABLE public.x (id int)"],
    ["migrator", "SELECT * FROM public.goals"],
    ["migrator", "CREATE TABLE public.x (id int)"],
    ["product", "SELECT * FROM identity.accounts"],
    ["product", "CREATE TABLE identity.x (id int)"],
  ] as const)("%s cannot run: %s", async (role, sql) => {
    await expect(db.query(role, sql)).rejects.toMatchObject(denied);
  });

  it("keeps the authorization gate at one unchangeable row", async () => {
    await expect(db.query("runtime", "UPDATE identity.authorization_gate SET singleton = false")).rejects.toMatchObject({ code: "23514" });
    await expect(db.query("admin", "INSERT INTO identity.authorization_gate VALUES (true)")).rejects.toMatchObject({ code: "23505" });
    expect((await db.query("runtime", "SELECT singleton FROM identity.authorization_gate FOR UPDATE")).rows).toEqual([{ singleton: true }]);
  });
});

describe("permission codes", () => {
  const insert = (code: string) => db.query("admin", "INSERT INTO identity.permissions VALUES (gen_random_uuid(), $1, 'ACTIVE', null, now(), now())", [code]);
  it.each(["identity.account.read", "identity.role.permissions.update", "investment.watch_list.manage", "a.b2.c"])("accepts %s", async (code) => {
    await expect(insert(code)).resolves.toBeDefined();
  });
  it.each(["report", "report.read", "a.b.", ".a.b.c", "a..b.c", "A.b.c", "a.watch-list.c", "a.2b.c", "a._b.c", "a.b.c\n"])("rejects %j", async (code) => {
    await expect(insert(code)).rejects.toMatchObject({ code: "23514", constraint: "permissions_code_check" });
  });
});
