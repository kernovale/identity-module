import { spawn, type ChildProcess } from "node:child_process";
import { createSecretKey, randomBytes } from "node:crypto";
import { createServer, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { PrismaPg } from "@prisma/adapter-pg";
import pg from "pg";
import { PrismaClient } from "../../sp-002/identity/generated/client.ts";
import { createTestDatabase, deployIdentity, type TestDatabase } from "../../sp-002/support/db.ts";
import type { KeyState } from "../../sp-005/src/keyring.ts";
import { SecretCipher } from "../../sp-005/src/secrets.ts";
import { connectionOptions, type DeliveryRequest, type WorkerPolicy } from "../src/outbox.ts";

export const keyHex = randomBytes(32).toString("hex");
export const key = (id: string, hex = keyHex, state: KeyState = "ACTIVE") => ({ id, state, key: createSecretKey(Buffer.from(hex, "hex")) });
export const cipher = new SecretCipher("outbox-payload", [key("k1")]);
/** Short times keep the suite fast. The ratios match the proposed defaults. */
export const policy: WorkerPolicy = { concurrency: 5, leaseMs: 1500, deliveryTimeoutMs: 500, maxAttempts: 3, backoffBaseMs: 100, backoffCapMs: 400, pollMs: 20 };
export const sleep = (ms: number) => new Promise<void>((done) => { setTimeout(done, ms); });
export async function until(check: () => Promise<boolean> | boolean, limitMs = 10_000): Promise<void> {
  const end = Date.now() + limitMs;
  while (!(await check())) {
    if (Date.now() > end) throw new Error("condition not reached");
    await sleep(15);
  }
}

export interface Fixture {
  readonly test: TestDatabase;
  readonly db: PrismaClient;
  readonly maintenance: PrismaClient;
  client(options?: string): PrismaClient;
  row(messageId: string): Promise<Record<string, unknown>>;
  close(): Promise<void>;
}
export async function createFixture(): Promise<Fixture> {
  const test = await createTestDatabase();
  const deployed = await deployIdentity(test);
  if (deployed.code !== 0) throw new Error(deployed.output);
  const maintenanceRole = `${test.name}_maintenance`;
  const password = randomBytes(12).toString("hex");
  await test.query("admin", `CREATE ROLE ${maintenanceRole} LOGIN PASSWORD '${password}'`);
  const sql = (await readFile(new URL("../sql/outbox.sql", import.meta.url), "utf8"))
    .replaceAll(':"maintenance"', pg.escapeIdentifier(maintenanceRole)).replaceAll(':"runtime"', pg.escapeIdentifier(test.roles.runtime));
  await test.query("migrator", sql);
  const clients: PrismaClient[] = [];
  const connect = (connectionString: string, options?: string) => {
    const created = new PrismaClient({ adapter: new PrismaPg({ connectionString, max: 10, options: `${connectionOptions()} ${options ?? ""}` }) });
    clients.push(created);
    return created;
  };
  const maintenanceUrl = new URL(test.url("admin"));
  maintenanceUrl.username = maintenanceRole;
  maintenanceUrl.password = password;
  return {
    test,
    db: connect(test.url("runtime")),
    maintenance: connect(maintenanceUrl.toString()),
    client: (options) => connect(test.url("runtime"), options),
    async row(messageId) {
      const { rows } = await test.query("admin", "SELECT * FROM identity.outbox_messages WHERE message_id = $1", [messageId]);
      return rows[0] as Record<string, unknown>;
    },
    async close() {
      for (const client of clients) await client.$disconnect();
      await test.drop();
      // test.drop removes only the roles it knows.
      const admin = new pg.Client({ connectionString: process.env["SPIKE_ADMIN_URL"] });
      await admin.connect();
      await admin.query(`DROP ROLE IF EXISTS ${maintenanceRole}`);
      await admin.end();
    },
  };
}

export interface Sink { readonly url: string; readonly received: DeliveryRequest[]; close(): Promise<void> }
/** A real HTTP server as mail provider. By default it accepts everything. */
export async function createSink(respond: (response: ServerResponse, request: DeliveryRequest) => void = (r) => { r.end(); }): Promise<Sink> {
  const received: DeliveryRequest[] = [];
  const server = createServer((request, response) => {
    const chunks: Buffer[] = [];
    request.on("data", (chunk: Buffer) => chunks.push(chunk));
    request.on("end", () => {
      const message = JSON.parse(Buffer.concat(chunks).toString("utf8")) as DeliveryRequest;
      received.push(message);
      respond(response, message);
    });
  });
  await new Promise<void>((done) => { server.listen(0, "127.0.0.1", done); });
  return {
    url: `http://127.0.0.1:${String((server.address() as AddressInfo).port)}`, received,
    close: () => new Promise((done) => { server.closeAllConnections(); server.close(() => { done(); }); }),
  };
}

export function spawnWorker(env: Record<string, string>): { readonly child: ChildProcess; output(): string; readonly exited: Promise<void> } {
  const child = spawn(process.execPath, ["--experimental-transform-types", "--disable-warning=ExperimentalWarning", fileURLToPath(new URL("../scripts/worker-process.ts", import.meta.url))],
    { env: { PATH: process.env["PATH"] ?? "", WORKER_KEY: keyHex, WORKER_POLICY: JSON.stringify(policy), ...env }, stdio: ["ignore", "pipe", "pipe"] });
  let output = "";
  child.stdout.on("data", (chunk: Buffer) => { output += chunk.toString(); });
  child.stderr.on("data", (chunk: Buffer) => { output += chunk.toString(); });
  // Fail at once with the reason instead of waiting for a worker that never started.
  const read = () => { if (child.exitCode) throw new Error(`worker exited: ${output}`); return output; };
  return { child, output: read, exited: new Promise((done) => { child.once("exit", () => { done(); }); }) };
}
