import { connect as connectSocket, createServer, type AddressInfo, type Server, type Socket } from "node:net";
import { inspect } from "node:util";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { connect } from "../src/client.js";
import { classify } from "../src/errors.js";
import { createPersistence, IdentityDatabaseError } from "../src/index.js";
import { admin } from "./server.js";
import { clear, createApi, createDatabase, EMAIL, HASH, KEY, type TestDatabase } from "./support.js";

let db: TestDatabase;
beforeAll(async () => { db = await createDatabase(); });
beforeEach(() => clear(db));
afterEach(async () => { await db.endSessions(); await db.closeReplicas(); });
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
    ["the host name is unknown", (url) => { url.hostname = "db.invalid"; url.searchParams.set("sslmode", "disable"); }],
  ])("when %s", async (_name, change) => {
    const url = changed(change);
    const error: unknown = await readNow(url).catch((e: unknown) => e);
    expect(error).toMatchObject(reason("DATABASE_UNAVAILABLE"));
    // The original names the host and the role.
    expect((error as Error).cause).toBeInstanceOf(IdentityDatabaseError);
    const password = new URL(url).password;
    expect(inspect(error, { depth: 10 })).not.toContain(password);
  });

  it("when the database takes no connections, as during maintenance", async () => {
    await admin(`ALTER DATABASE ${db.name} ALLOW_CONNECTIONS false`);
    try {
      await expect(readNow(db.url("runtime"))).rejects.toMatchObject(reason("DATABASE_UNAVAILABLE"));
    } finally {
      await admin(`ALTER DATABASE ${db.name} ALLOW_CONNECTIONS true`);
    }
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

  it.each(["08006", "28P01", "3D000", "25006", "25P03", "53100", "53200", "53300", "57014", "57P01"])("for SQLSTATE %s", (originalCode) => {
    expect(classify(Object.assign(new Error("x"), { name: "DriverAdapterError", cause: { kind: "postgres", originalCode } }))).toBe("UNAVAILABLE");
  });
});

it("closes every connection", async () => {
  const persistence = createPersistence({ connectionString: db.url("runtime") });
  const open = () => db.query("SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND usename LIKE '%_runtime'");
  const before = (await open()).length;
  await persistence.unitOfWork.run((tx) => tx.now());
  expect(await open()).toHaveLength(before + 1);
  await persistence.close();
  await expect.poll(async () => (await open()).length).toBeLessThanOrEqual(before);
});

describe("packets disappear without a reset", () => {
  it("ends the wait, and the pool works again once the network does", async () => {
    const target = new URL(db.url("runtime"));
    const network = { silent: false };
    const upstreams: Socket[] = [];
    const server = createServer({ allowHalfOpen: true }, (client) => {
      const upstream = connectSocket({ port: Number(target.port), host: target.hostname, allowHalfOpen: true });
      upstreams.push(upstream);
      // A connection that lost a packet stays dead, like after a failover. Nobody hears that the other side closes it.
      const state = { dead: false };
      for (const [from, to] of [[client, upstream], [upstream, client]] as const) {
        from.on("data", (data) => { if (network.silent) state.dead = true; if (!state.dead) to.write(data); });
        from.on("error", () => { if (!state.dead) to.destroy(); });
        from.on("close", () => { if (!state.dead) to.destroy(); });
      }
    });
    await new Promise<void>((done) => { server.listen(0, "127.0.0.1", done); });
    try {
      const { unitOfWork } = db.replica(changed((url) => { url.host = `127.0.0.1:${String((server.address() as AddressInfo).port)}`; }), 2);
      const started = Date.now();
      const lost = [1, 2].map(() => unitOfWork.run(async (tx) => {
        await tx.now();
        await new Promise((done) => { setTimeout(done, 200); });
        network.silent = true;
        await tx.now();
      }));
      expect(await Promise.allSettled(lost)).toMatchObject([1, 2].map(() => ({ status: "rejected", reason: reason("DATABASE_UNAVAILABLE") })));
      expect(Date.now() - started).toBeLessThan(8000);
      network.silent = false;
      const healed = Date.now();
      await Promise.all([1, 2, 3, 4].map(() => unitOfWork.run((tx) => tx.now())));
      expect(Date.now() - healed).toBeLessThan(1000);
    } finally {
      for (const upstream of upstreams) upstream.destroy();
      server.close();
    }
  });
});

describe("the answer to COMMIT is lost", () => {
  /** Forwards everything until the server has answered a COMMIT. Then it cuts the client off, or stays silent. */
  async function proxy(silent = false): Promise<{ server: Server; url: string; arm: () => void }> {
    const target = new URL(db.url("runtime"));
    let armed = false;
    const server = createServer((client) => {
      const upstream = connectSocket(Number(target.port), target.hostname);
      let committing = false;
      client.on("data", (data) => { if (armed && data.includes("COMMIT")) committing = true; upstream.write(data); });
      upstream.on("data", (data) => { if (committing && silent) return; if (committing) { client.destroy(); upstream.destroy(); } else client.write(data); });
      for (const [from, to] of [[client, upstream], [upstream, client]] as const) { from.on("error", () => { to.destroy(); }); from.on("close", () => { to.destroy(); }); }
    });
    await new Promise<void>((done) => { server.listen(0, "127.0.0.1", done); });
    return { server, url: changed((url) => { url.host = `127.0.0.1:${String((server.address() as AddressInfo).port)}`; }), arm: () => { armed = true; } };
  }

  it.each([["cut off", false], ["silent", true]])("says that the outcome is unknown and does not repeat the work (%s)", async (_name, silent) => {
    const { server, url, arm } = await proxy(silent);
    try {
      const { unitOfWork } = db.replica(url, 1);
      let runs = 0;
      await expect(unitOfWork.run(async (tx) => {
        runs++;
        const now = await tx.now();
        await tx.events.append([{ eventId: "6b1f2f0e-3f0a-4a53-8f4c-0c8d1b6c2a11", type: "ACCOUNT_REGISTERED", outcome: "SUCCESS", accountId: "6b1f2f0e-3f0a-4a53-8f4c-0c8d1b6c2a12", occurredAt: now, traceId: null }]);
        arm();
      })).rejects.toMatchObject(reason("OUTCOME_UNKNOWN"));
      expect(runs).toBe(1);
      expect(await db.query("SELECT 1 FROM identity.security_events")).toHaveLength(1);
    } finally {
      server.close();
    }
  });
});

describe("the answer to COMMIT of a whole use case is lost", () => {
  it.each(["login", "refresh"] as const)("at %s: no secret leaves, and a repeated refresh counts as reuse", async (what) => {
    const healthy = await createApi(db.replica());
    await healthy.register();
    await healthy.confirm();
    const first = await healthy.login();
    if (!first.ok || first.value.kind !== "AUTHENTICATED") throw new Error("expected a login");
    const { refreshToken, sessionId } = first.value.session;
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
    try {
      const api = await createApi(db.replica(changed((url) => { url.host = `127.0.0.1:${String((server.address() as AddressInfo).port)}`; })));
      // Signing is the last step, so the next COMMIT is the one of the use case.
      api.signing = () => { armed = true; return Promise.resolve(); };
      const error: unknown = await (what === "login" ? api.login() : api.refresh(refreshToken)).catch((e: unknown) => e);
      expect(error).toMatchObject(reason("OUTCOME_UNKNOWN"));
      expect(inspect(error, { depth: 10, showHidden: true })).not.toContain(refreshToken);
      if (what === "login") expect(await db.query("SELECT 1 FROM identity.sessions")).toHaveLength(2);
      else {
        expect(await healthy.refresh(refreshToken)).toMatchObject({ ok: false, error: { code: "SESSION_INVALID" } });
        expect(await db.query("SELECT revoked_reason FROM identity.sessions WHERE session_id = $1", [sessionId])).toEqual([{ revoked_reason: "REFRESH_REUSE" }]);
      }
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
    for (const name of ["options", "lock_timeout", "idle_in_transaction_session_timeout", "query_timeout"]) expect(() => createPersistence({ connectionString: `${url}?${name}=0` })).toThrow(`must not set "${name}"`);
  });
  it.each(["", "mysql://user:hunter2@localhost/db", "not a url hunter2"])("refuse %j without repeating it", (connectionString) => {
    expect(() => createPersistence({ connectionString })).toThrow(/^connectionString must be a PostgreSQL URL$/);
  });
  it.each([0, 1.5, 101])("refuse %s connections", (maxConnections) => {
    expect(() => createPersistence({ connectionString: db.url("runtime"), maxConnections })).toThrow(RangeError);
  });
});
