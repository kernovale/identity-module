import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { connect, createServer, type AddressInfo, type Server } from "node:net";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { createSecureContext, TLSSocket } from "node:tls";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { migrate, migrationUrls } from "../src/migrate.js";
import { alwaysCheckCertificate } from "../src/tls.js";
import { createPersistence } from "../src/index.js";
import { admin, bootstrap, query, roleName, urlFor } from "./server.js";
import { server } from "./support.js";

let work: string;
let name: string;
let round = 0;
const proxies: Server[] = [];
const file = (path: string) => join(work, path);
const openssl = (...args: string[]) => execFileSync("openssl", args, { cwd: work, stdio: "pipe" });

/** An authority, and a certificate of it for the host. */
async function issue(authority: string, host: string, name = authority): Promise<void> {
  if (name === authority) openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30", "-subj", `/CN=${authority}`, "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign", "-keyout", `${authority}.key`, "-out", `${authority}.pem`);
  openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", `/CN=${host}`, "-keyout", `${name}-host.key`, "-out", `${name}.csr`);
  await writeFile(file(`${name}.ext`), `subjectAltName=DNS:${host}\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n`);
  openssl("x509", "-req", "-days", "30", "-in", `${name}.csr`, "-CA", `${authority}.pem`, "-CAkey", `${authority}.key`, "-set_serial", "7", "-extfile", `${name}.ext`, "-out", `${name}-host.pem`);
}
/** PostgreSQL behind TLS. Connection n shows certificate n, the last one from then on. "none" refuses TLS. */
async function listen(...certificates: string[]): Promise<{ port: number; connections: () => number }> {
  const target = new URL(urlFor(server, "admin", name));
  const contexts = await Promise.all(certificates.map(async (c) => (c === "none" ? undefined : createSecureContext({ key: await readFile(file(`${c}-host.key`)), cert: await readFile(file(`${c}-host.pem`)) }))));
  let count = 0;
  const proxy = createServer((socket) => {
    const secureContext = contexts[Math.min(count++, contexts.length - 1)];
    socket.on("error", () => { socket.destroy(); });
    socket.once("data", (first) => {
      const wantsTls = first.length === 8 && first.readInt32BE(4) === 80877103;
      const upstream = connect(Number(target.port), target.hostname);
      if (wantsTls) socket.write(secureContext ? "S" : "N"); else upstream.write(first);
      const client = wantsTls && secureContext ? new TLSSocket(socket, { isServer: true, secureContext }) : socket;
      for (const [from, to] of [[client, upstream], [upstream, client]] as const) { from.on("error", () => { to.destroy(); }); from.on("close", () => { to.destroy(); }); from.pipe(to); }
    });
  });
  proxies.push(proxy);
  await new Promise<void>((done) => { proxy.listen(0, "127.0.0.1", done); });
  return { port: (proxy.address() as AddressInfo).port, connections: () => count };
}
const url = (port: number, params: string, role: "migrator" | "runtime" = "migrator") => { const u = new URL(urlFor(server, role, name)); u.host = `localhost:${String(port)}`; return `${u.href}?${params}`; };
const run = (connectionString: string, change: Partial<Parameters<typeof migrate>[0]> = {}) => migrate({
  connectionString, runtimeRole: roleName(server, "runtime"), maintenanceRole: roleName(server, "maintenance"), enginePath: server.enginePath, ...change });
const tables = async () => (await query(urlFor(server, "admin", name), "SELECT 1 FROM pg_tables WHERE schemaname = 'identity'")).length;

beforeAll(async () => {
  work = await mkdtemp(join(tmpdir(), "identity-tls-"));
  await Promise.all([issue("good", "localhost"), issue("other", "localhost")]);
  // The right authority, so that only the host name is wrong.
  await issue("good", "db.example.test", "elsewhere");
});
beforeEach(async () => { name = `${server.id}_tls${String(round++)}`; await bootstrap(server, name); });
afterAll(async () => {
  for (const proxy of proxies) proxy.close();
  for (let i = 0; i < round; i++) await admin(`DROP DATABASE ${server.id}_tls${String(i)} WITH (FORCE)`);
  await rm(work, { recursive: true });
});
const now = async (connectionString: string) => { const p = createPersistence({ connectionString }); try { return await p.unitOfWork.run((tx) => tx.now()); } finally { await p.close(); } };
const verified = (authority: string) => `sslmode=verify-full&sslrootcert=${encodeURIComponent(file(`${authority}.pem`))}`;

describe("identity-migrate over TLS", () => {
  it("works with a certificate that the given authority issued, and with relative paths", async () => {
    const { port, connections } = await listen("good");
    await run(url(port, `sslmode=verify-full&sslrootcert=${encodeURIComponent(relative(process.cwd(), file("good.pem")))}`), { enginePath: relative(process.cwd(), server.enginePath) });
    expect(await tables()).toBe(14);
    expect(connections()).toBeGreaterThan(1);
  });
  // The first connection is the check with the other driver. It would hide what the engine accepts.
  it.each([["no TLS", "none"], ["an unknown authority", "other"], ["another host name", "elsewhere"]])("sends the engine to no server with %s", async (_name, certificate) => {
    for (const certificates of [[certificate], ["good", certificate]]) {
      const { port, connections } = await listen(...certificates);
      await expect(run(url(port, verified("good")))).rejects.toThrow();
      expect(connections()).toBeGreaterThanOrEqual(certificates.length);
      expect(await tables()).toBe(0);
    }
  });
  it("does not trust a private authority that nobody named", async () => {
    const { port } = await listen("good");
    await expect(run(url(port, "sslmode=verify-full"))).rejects.toThrow();
    expect(await tables()).toBe(0);
  });
  it.each(["sslmode=require", "sslmode=prefer", "sslmode=no-verify", "sslmode=verify-ca", "sslmode=VERIFY-FULL", "sslmode=verify-full&sslaccept=accept_invalid_certs", "ssl=true", "sslrootcert=x", "host=elsewhere", "schema=public"])(
    "refuses %s, which the engine reads differently", (params) => { expect(() => migrationUrls(`postgresql://u:hunter2@localhost/db?${params}`)).toThrow(/^(?!.*hunter2).*(sslmode|sslrootcert)/); });
  it("needs an explicit choice for another machine, and ignores PGSSLMODE", () => {
    expect(() => migrationUrls("postgresql://u:hunter2@db.example.test/db")).toThrow(/^sslmode of the migration URL must be/);
    const plain = { driver: "postgresql://u:p@localhost/db?sslmode=disable&sslnegotiation=postgres", engine: "postgresql://u:p@localhost/db?schema=identity&sslmode=disable" };
    expect(migrationUrls("postgresql://u:p@localhost/db")).toEqual(plain);
    expect(migrationUrls("postgresql://u:p@db/db?sslmode=disable").driver).toBe("postgresql://u:p@db/db?sslmode=disable&sslnegotiation=postgres");
  });
  it("adds the rights even when the server closes idle connections during the migration", async () => {
    await admin(`ALTER DATABASE ${name} SET idle_session_timeout = '20ms'`);
    await run(urlFor(server, "migrator", name));
    expect(await query(urlFor(server, "admin", name), `SELECT has_table_privilege('${roleName(server, "runtime")}', 'identity.accounts', 'INSERT') AS ok`)).toEqual([{ ok: true }]);
  });
  it("refuses a URL without repeating it", () => { expect(() => migrationUrls("hunter2")).toThrow(/^the migration URL must be a PostgreSQL URL$/); });
  it.each([["the migration role", "migrator"], ["the same role twice", "maintenance"]] as const)("refuses %s as the runtime role", async (_name, role) => {
    await expect(run(urlFor(server, "migrator", name), { runtimeRole: roleName(server, role) })).rejects.toThrow("three different roles");
    expect(await tables()).toBe(0);
  });
});

describe("NODE_TLS_REJECT_UNAUTHORIZED=0", () => {
  beforeEach(() => { vi.stubEnv("NODE_TLS_REJECT_UNAUTHORIZED", "0"); });
  afterEach(() => { vi.unstubAllEnvs(); });
  it.each([["an unknown authority", "other"], ["another host name", "elsewhere"]])("still refuses %s, for migration and runtime", async (_name, certificate) => {
    // The first connection is the driver, the second the engine.
    for (const certificates of [[certificate], ["good", certificate]]) {
      await expect(run(url((await listen(...certificates)).port, verified("good")))).rejects.toThrow();
      expect(await tables()).toBe(0);
    }
    await expect(now(url((await listen(certificate)).port, verified("good"), "runtime"))).rejects.toMatchObject({ reason: "DATABASE_UNAVAILABLE" });
    expect(await now(url((await listen("good")).port, verified("good"), "runtime"))).toBeInstanceOf(Date);
  });
  it("leaves the check to the driver of the migration, before the engine starts", async () => {
    const { port, connections } = await listen("other");
    await expect(run(url(port, verified("good")))).rejects.toThrow(/certificate/i);
    expect(connections()).toBe(1);
  });
});

describe("the runtime over TLS", () => {
  it("ignores PGSSLMODE and PGSSLNEGOTIATION for a local database, also in the migration", async () => {
    vi.stubEnv("PGSSLMODE", "require");
    vi.stubEnv("PGSSLNEGOTIATION", "direct");
    try {
      await run(urlFor(server, "migrator", name));
      const plain = urlFor(server, "runtime", name);
      for (const params of ["", "?", "#f", "?#f", "?application_name=x", "?application_name=x#f", "?sslmode=disable"]) expect(await now(plain + params)).toBeInstanceOf(Date);
    } finally { vi.unstubAllEnvs(); }
  });
  it("refuses a driver that lost the certificate settings", () => {
    expect(() => { alwaysCheckCertificate({ connection: { ssl: true } }); }).toThrow("ignores the certificate settings");
  });
  // They would not encrypt anything.
  it.each(["sslrootcert=x", "sslcert=x", "sslkey=x", "sslrootc%65rt=x", "sslmode=disable&sslrootcert=x", "sslmode=verify-full&sslmode=disable&sslrootcert=x"])("refuses %s without TLS", async (params) => {
    await expect(open("localhost", `?${params}`)).rejects.toThrow(/need sslmode=verify-full$/);
  });
  const open = async (host: string, params: string) => { await createPersistence({ connectionString: `postgresql://u:hunter2@${host}/db${params}` }).close(); };
  it.each([["db.example.test", ""], ["127.0.0.1", "?host=db.example.test"], ["localhost", "?sslmode=require"], ["db.example.test", "?sslmode=no-verify"], ["db.example.test", "?sslmode=prefer"], ["localhost", "?ssl=true"], ["localhost", "?sslnegotiation=direct"],
    ["db.example.test", "?sslmode=verify-full&sslmode=no-verify"], ["localhost", "?host=127.0.0.1&host=db.example.test"], ["db.example.test", "?sslm%6Fde=verify-full&x=%"], ["db.example.test", "?sslm%6Fde=verify-full&x=a b"]])("refuses %s%s, without repeating the URL", async (host, params) => {
    await expect(open(host, params)).rejects.toThrow(/^(?!.*(hunter2|example)).*(ssl|percent)/);
  });
  it.each([["localhost", ""], ["127.0.0.1", ""], ["[::1]", ""], ["localhost", "?host=/var/run/postgresql"], ["db.example.test", "?sslmode=verify-full"], ["db.example.test", "?sslmode=disable"]])("accepts %s%s", async (host, params) => {
    await expect(open(host, params)).resolves.toBeUndefined();
  });
  it("works with the right certificate only", async () => {
    const { port } = await listen("good");
    expect(await now(url(port, verified("good"), "runtime"))).toBeInstanceOf(Date);
    for (const certificate of ["other", "elsewhere", "none"]) {
      const bad = await listen(certificate);
      await expect(now(url(bad.port, verified("good"), "runtime"))).rejects.toMatchObject({ reason: "DATABASE_UNAVAILABLE" });
    }
  });
});
