import { connect as connectSocket, createServer, type AddressInfo, type Server } from "node:net";
import { inspect } from "node:util";
import { IdentityUnavailableError } from "@kernovale/identity-core";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { connect } from "../src/client.js";
import { createPersistence, IdentityDatabaseError } from "../src/index.js";
import { clear, createApi, createDatabase, EMAIL, HASH, KEY, type TestDatabase } from "./support.js";

let db: TestDatabase;
beforeAll(async () => { db = await createDatabase(); });
beforeEach(() => clear(db));
afterAll(() => db.close());

const reason = (expected: string) => ({ name: "IdentityUnavailableError", reason: expected });
const changed = (change: (url: URL) => void) => { const url = new URL(db.url("runtime")); change(url); return url.href; };
const readNow = (url: string) => db.replica(url).unitOfWork.run((tx) => tx.now());

describe("the database is unavailable", () => {
  it.each<[string, (url: URL) => void]>([
    ["nothing listens", (url) => { url.port = "1"; }],
    ["the password is wrong", (url) => { url.password = "wrong"; }],
    ["the role does not exist", (url) => { url.username = "nobody_here"; }],
    ["the database does not exist", (url) => { url.pathname = "/no_such_database"; }],
    ["the host name is unknown", (url) => { url.hostname = "db.invalid"; }],
  ])("when %s", async (_name, change) => {
    const url = changed(change);
    const error: unknown = await readNow(url).catch((e: unknown) => e);
    expect(error).toMatchObject(reason("DATABASE_UNAVAILABLE"));
    // The original names the host and the role.
    expect((error as Error).cause).toBeInstanceOf(IdentityDatabaseError);
    const password = new URL(url).password;
    expect(inspect(error, { depth: 10 })).not.toContain(password);
  });

  it("when the connection dies while it waits for a lock, and nothing is stored", async () => {
    const api = await createApi(db.replica());
    await api.register();
    await db.query("TRUNCATE identity.rate_limit_attempts");
    const session = await db.session();
    await session.query("SELECT 1 FROM identity.accounts FOR UPDATE");
    const resend = expect(api.resend()).rejects.toMatchObject(reason("DATABASE_UNAVAILABLE"));
    await db.waiting(1);
    await db.query("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'");
    await resend;
    expect(await db.query("SELECT 1 FROM identity.outbox_messages")).toHaveLength(1);
  });

  it("when the pool is exhausted", async () => {
    const { unitOfWork } = db.replica(undefined, 1);
    let free: () => void = () => undefined;
    const busy = unitOfWork.run(() => new Promise<void>((done) => { free = done; }));
    await expect(unitOfWork.run((tx) => tx.now())).rejects.toMatchObject(reason("DATABASE_UNAVAILABLE"));
    free();
    await busy;
  });

  it("when a transaction stalls: PostgreSQL ends it and frees the locks", async () => {
    const api = await createApi(db.replica());
    await api.register();
    await expect(db.replica().unitOfWork.run(async (tx) => {
      await tx.accounts.lockByEmail(KEY);
      await new Promise((done) => { setTimeout(done, 5600); });
      await tx.now();
    })).rejects.toMatchObject(reason("DATABASE_UNAVAILABLE"));
    const session = await db.session();
    await expect(session.query("SELECT 1 FROM identity.accounts FOR UPDATE NOWAIT")).resolves.toBeDefined();
  });

  it("when the server is read-only, as after a failover", async () => {
    const api = await createApi(db.replica());
    await db.query(`ALTER DATABASE ${db.name} SET default_transaction_read_only = on`);
    try {
      const readOnly = await createApi(db.replica());
      await expect(readOnly.register()).rejects.toMatchObject(reason("DATABASE_UNAVAILABLE"));
    } finally {
      const session = await db.session();
      await session.query("SET TRANSACTION READ WRITE");
      await session.query(`ALTER DATABASE ${db.name} RESET default_transaction_read_only`);
      await session.query("COMMIT");
    }
    await expect(api.register()).resolves.toMatchObject({ ok: true });
  });

  it("after close", async () => {
    const persistence = createPersistence({ connectionString: db.url("runtime") });
    await persistence.unitOfWork.run((tx) => tx.now());
    await persistence.close();
    await expect(persistence.rateLimits.takeFixed("A", Buffer.alloc(32), { limit: 1, windowSeconds: 60 }).then(() => "answered", (error: unknown) => error)).resolves.toSatisfy(
      (result: unknown) => result === "answered" || result instanceof IdentityUnavailableError);
  });
});

describe("the answer to COMMIT is lost", () => {
  /** Forwards everything and cuts the client off once the server has answered a COMMIT. */
  async function proxy(): Promise<{ server: Server; url: string; arm: () => void }> {
    const target = new URL(db.url("runtime"));
    let armed = false;
    const server = createServer((client) => {
      const upstream = connectSocket(Number(target.port), target.hostname);
      let committing = false;
      client.on("data", (data) => { if (armed && data.includes("COMMIT")) committing = true; upstream.write(data); });
      upstream.on("data", (data) => { if (committing) { client.destroy(); upstream.destroy(); } else client.write(data); });
      for (const [from, to] of [[client, upstream], [upstream, client]] as const) { from.on("error", () => { to.destroy(); }); from.on("close", () => { to.destroy(); }); }
    });
    await new Promise<void>((done) => { server.listen(0, "127.0.0.1", done); });
    return { server, url: changed((url) => { url.host = `127.0.0.1:${String((server.address() as AddressInfo).port)}`; }), arm: () => { armed = true; } };
  }

  it("says that the outcome is unknown and does not repeat the work", async () => {
    const { server, url, arm } = await proxy();
    try {
      const { unitOfWork } = db.replica(url, 1);
      let runs = 0;
      await expect(unitOfWork.run(async (tx) => {
        runs++;
        const now = await tx.now();
        await tx.events.append({ eventId: "6b1f2f0e-3f0a-4a53-8f4c-0c8d1b6c2a11", type: "ACCOUNT_REGISTERED", outcome: "SUCCESS", accountId: "6b1f2f0e-3f0a-4a53-8f4c-0c8d1b6c2a12", occurredAt: now, traceId: null });
        arm();
      })).rejects.toMatchObject(reason("OUTCOME_UNKNOWN"));
      expect(runs).toBe(1);
      expect(await db.query("SELECT 1 FROM identity.security_events")).toHaveLength(1);
    } finally {
      server.close();
    }
  });
});

describe("unexpected errors", () => {
  const secrets = [EMAIL, KEY, HASH, "original"];
  const quiet = (error: unknown) => { const text = inspect(error, { depth: 10, showHidden: true }); for (const secret of secrets) expect(text).not.toContain(secret); };
  const create = (passwordHash: string, accountId = "6b1f2f0e-3f0a-4a53-8f4c-0c8d1b6c2a13") => db.replica().unitOfWork.run(async (tx) => {
    const now = await tx.now();
    await tx.accounts.createPending({ accountId, email: { original: EMAIL, normalized: KEY } as never, passwordHash, now, pendingUntil: now });
  });

  it("name a constraint and no values", async () => {
    const error: unknown = await create(`x${HASH}`).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(IdentityDatabaseError);
    expect(error).toMatchObject({ code: "23514", constraint: "password_credentials_phc_check" });
    quiet(error);
  });
  it("do not quote the arguments of an invalid query", async () => {
    const error: unknown = await create({ HASH } as never).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(IdentityDatabaseError);
    quiet(error);
  });
  it("do not quote the address of a conflict", async () => {
    await create(HASH + "$x");
    quiet(await create(HASH + "$x", "6b1f2f0e-3f0a-4a53-8f4c-0c8d1b6c2a14").catch((e: unknown) => e));
  });
  it("of the caller pass through unchanged and roll back", async () => {
    const mine = new TypeError("mine");
    await expect(db.replica().unitOfWork.run(async (tx) => {
      const now = await tx.now();
      await tx.accounts.createPending({ accountId: "6b1f2f0e-3f0a-4a53-8f4c-0c8d1b6c2a13", email: { original: EMAIL, normalized: KEY } as never, passwordHash: HASH + "$x", now, pendingUntil: now });
      throw mine;
    })).rejects.toBe(mine);
    expect(await db.query("SELECT 1 FROM identity.accounts")).toEqual([]);
  });
});

describe("connection settings", () => {
  it("limit idle transactions, lock waits and dead connections", async () => {
    const url = db.url("runtime");
    const client = connect({ connectionString: url });
    try {
      // PostgreSQL shows the keepalive settings as 0 on a Unix socket only.
      const rows = await client.$queryRaw`SELECT name, setting FROM pg_settings WHERE name IN ('idle_in_transaction_session_timeout', 'lock_timeout', 'tcp_keepalives_idle', 'tcp_keepalives_interval', 'tcp_keepalives_count') ORDER BY name`;
      expect(rows).toEqual([{ name: "idle_in_transaction_session_timeout", setting: "5000" }, { name: "lock_timeout", setting: "3000" },
        { name: "tcp_keepalives_count", setting: "3" }, { name: "tcp_keepalives_idle", setting: "30" }, { name: "tcp_keepalives_interval", setting: "10" }]);
    } finally {
      await client.$disconnect();
    }
    for (const name of ["options", "lock_timeout", "idle_in_transaction_session_timeout"]) expect(() => createPersistence({ connectionString: `${url}?${name}=0` })).toThrow(`must not set "${name}"`);
  });
  it.each(["", "mysql://user:hunter2@localhost/db", "not a url hunter2"])("refuse %j without repeating it", (connectionString) => {
    expect(() => createPersistence({ connectionString })).toThrow(/^connectionString must be a PostgreSQL URL$/);
  });
  it.each([0, 1.5, 101])("refuse %s connections", (maxConnections) => {
    expect(() => createPersistence({ connectionString: db.url("runtime"), maxConnections })).toThrow(RangeError);
  });
});
