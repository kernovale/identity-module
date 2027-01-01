import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { connect, createServer, type AddressInfo, type Server } from "node:net";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { createSecureContext, TLSSocket } from "node:tls";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { engineUrl, migrate } from "../src/migrate.js";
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
async function issue(authority: string, host: string): Promise<void> {
  openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30", "-subj", `/CN=${authority}`, "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign", "-keyout", `${authority}.key`, "-out", `${authority}.pem`);
  openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", `/CN=${host}`, "-keyout", `${authority}-host.key`, "-out", `${authority}.csr`);
  await writeFile(file(`${authority}.ext`), `subjectAltName=DNS:${host}\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n`);
  openssl("x509", "-req", "-days", "30", "-in", `${authority}.csr`, "-CA", `${authority}.pem`, "-CAkey", `${authority}.key`, "-CAcreateserial", "-extfile", `${authority}.ext`, "-out", `${authority}-host.pem`);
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
  await Promise.all([issue("good", "localhost"), issue("other", "localhost"), issue("elsewhere", "db.example.test")]);
});
beforeEach(async () => { name = `${server.id}_tls${String(round++)}`; await bootstrap(server, name); });
afterAll(async () => {
  for (const proxy of proxies) proxy.close();
  for (let i = 0; i < round; i++) await admin(`DROP DATABASE ${server.id}_tls${String(i)} WITH (FORCE)`);
  await rm(work, { recursive: true });
});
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
      const authority = certificate === "elsewhere" && certificates.length === 1 ? "elsewhere" : "good";
      await expect(run(url(port, verified(authority)))).rejects.toThrow();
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
    "refuses %s, which the engine reads differently", (params) => { expect(() => engineUrl(`postgresql://u:hunter2@localhost/db?${params}`)).toThrow(/^(?!.*hunter2).*(sslmode|sslrootcert)/); });
  it("refuses a URL without repeating it", () => { expect(() => engineUrl("hunter2")).toThrow(/^the migration URL must be a PostgreSQL URL$/); });
  it.each([["the migration role", "migrator"], ["the same role twice", "maintenance"]] as const)("refuses %s as the runtime role", async (_name, role) => {
    await expect(run(urlFor(server, "migrator", name), { runtimeRole: roleName(server, role) })).rejects.toThrow("three different roles");
    expect(await tables()).toBe(0);
  });
});

describe("the runtime over TLS", () => {
  const now = async (connectionString: string) => { const p = createPersistence({ connectionString }); try { return await p.unitOfWork.run((tx) => tx.now()); } finally { await p.close(); } };
  it("works with the right certificate only", async () => {
    const { port } = await listen("good");
    expect(await now(url(port, verified("good"), "runtime"))).toBeInstanceOf(Date);
    for (const certificate of ["other", "elsewhere", "none"]) {
      const bad = await listen(certificate);
      await expect(now(url(bad.port, verified(certificate === "elsewhere" ? "elsewhere" : "good"), "runtime"))).rejects.toMatchObject({ reason: "DATABASE_UNAVAILABLE" });
    }
  });
});
