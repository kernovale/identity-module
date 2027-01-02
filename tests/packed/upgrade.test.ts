// A9: a database that the code of M2 created and filled, updated in the documented order while the API of M2 still runs.
// Builds the merge commit of M2, so it needs the whole Git history.
import { execFile } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { afterAll, beforeAll, expect, inject, it } from "vitest";
import { createSmtpServer, readMail, type TestSmtpServer } from "../../packages/identity-node/test/smtp-server.js";
import { CONFIRM, cookiesOf, FROM_PAGE, LOGIN, post, REFRESH, REGISTER, RESEND, send } from "../../packages/identity-nestjs/test/support.js";
import { admin, bootstrap, migrateDatabase, query, roleName, urlFor } from "../../packages/identity-prisma/test/server.js";
import { exampleIn } from "../database/processes.js";

const M2 = "bc040722254df0c73f9a505437703810689b2a34";
const root = fileURLToPath(new URL("../../", import.meta.url));
const execute = promisify(execFile);
const server = inject("server");
const [filled, empty] = [`${server.id}_upgrade`, `${server.id}_empty`];
const PASSWORD = "violet harbour lantern";
const OTHER = "copper meadow telescope";
const PAGE = { ...FROM_PAGE, origin: "http://localhost:3001" };

let old: string;
let smtp: TestSmtpServer;
const examples: ReturnType<typeof exampleIn>[] = [];
beforeAll(async () => {
  old = await mkdtemp(join(tmpdir(), "identity-m2-"));
  await execute("git", ["archive", "--output", join(old, "m2.tar"), M2], { cwd: root });
  await execute("tar", ["-xf", "m2.tar"], { cwd: old });
  await execute("pnpm", ["install", "--frozen-lockfile", "--prefer-offline"], { cwd: old });
  await execute("pnpm", ["build"], { cwd: old });
  smtp = await createSmtpServer();
}, 300_000);
afterAll(async () => {
  for (const example of examples) example.kill();
  await smtp.close();
  for (const name of [filled, empty]) await admin(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
  await rm(old, { recursive: true, force: true });
});

const migrateM2 = (database: string) => execute(process.execPath, ["packages/identity-prisma/dist/migrate-command.js"], { cwd: old, env: {
  ...process.env, IDENTITY_MIGRATION_URL: urlFor(server, "migrator", database), IDENTITY_RUNTIME_ROLE: roleName(server, "runtime"), IDENTITY_MAINTENANCE_ROLE: roleName(server, "maintenance"), PRISMA_SCHEMA_ENGINE_BINARY: server.enginePath } });
const migrations = (database: string) => query(urlFor(server, "admin", database), "SELECT migration_name AS name FROM identity._prisma_migrations WHERE finished_at IS NOT NULL ORDER BY 1");
const BOTH = [{ name: "20270101000000_registration" }, { name: "20270102000000_login_sessions" }];

it("an empty database of M2", async () => {
  await bootstrap(server, empty);
  await migrateM2(empty);
  expect(await migrations(empty)).toEqual(BOTH.slice(0, 1));
  for (let i = 0; i < 2; i++) await migrateDatabase(server, empty);
  expect(await migrations(empty)).toEqual(BOTH);
});

it("a filled database of M2: no row changes, its API goes on, and then M3 takes over mails, proofs and passwords", { timeout: 120_000 }, async () => {
  await bootstrap(server, filled);
  await migrateM2(filled);
  const run = <T extends Record<string, unknown>>(sql: string) => query<T>(urlFor(server, "admin", filled), sql);
  const [m2, m3] = [exampleIn(join(old, "examples/nestjs-api")), exampleIn()];
  examples.push(m2, m3);
  const url = urlFor(server, "runtime", filled);
  // The keys of M2 stay. M3 only adds the one for access tokens.
  const { IDENTITY_ACCESS_TOKEN_KEYS, ...settings } = { ...await m2.environment(url, smtp.port), IDENTITY_TRUSTED_PROXIES: "127.0.0.1" } as Record<string, string>;
  expect(IDENTITY_ACCESS_TOKEN_KEYS).toBeUndefined();
  const added = (await m3.environment(url, smtp.port))["IDENTITY_ACCESS_TOKEN_KEYS"] ?? "";

  const oldApi = m2.run("api", settings);
  const oldWorker = m2.run("worker", settings);
  await oldWorker.event("WORKER_STARTED");
  let port = Number((await oldApi.event("API_STARTED"))["port"]);
  let client = 0;
  const call = (path: string, body: object, headers = {}) => post(port, path, body, { "x-forwarded-for": `198.51.100.${String(++client)}`, ...headers });
  const register = async (name: string, password = PASSWORD) => { expect((await call(REGISTER, { email: `${name}@example.test`, password })).status).toBe(202); };
  /** The proof in the last mail to this address. */
  const proof = async (name: string, count = 1) => {
    const mails = () => smtp.mails.filter(({ to, data }) => to.includes(`<${name}@example.test>`) && readMail(data).text.includes("#proof="));
    await expect.poll(() => mails().length, { timeout: 15_000 }).toBe(count);
    return /#proof=([\w-]+)/.exec(readMail(mails().at(-1)?.data ?? "").text)?.[1] ?? "";
  };
  const confirm = async (proofToken: string) => (await call(CONFIRM, { verificationAction: "CONFIRM_EXISTING_CREDENTIAL", proofToken, password: PASSWORD })).status;

  // Every kind of account and message that M2 knows.
  for (const name of ["active", "suspended", "pending", "restarted"]) await register(name, name === "restarted" ? OTHER : PASSWORD);
  for (const name of ["active", "suspended"]) expect(await confirm(await proof(name))).toBe(204);
  expect((await call(CONFIRM, { verificationAction: "RESTART_REGISTRATION", proofToken: await proof("restarted"), newPassword: PASSWORD })).status).toBe(204);
  const pendingProof = await proof("pending");
  // The notice that the account exists. A second mail within a minute would be held back.
  await run("DELETE FROM identity.rate_limit_attempts");
  await register("active");
  await expect.poll(() => smtp.mails.length, { timeout: 15_000 }).toBe(5);
  await run("UPDATE identity.accounts SET status = 'SUSPENDED' WHERE account_id = (SELECT account_id FROM identity.account_email_claims WHERE normalized_email = 'SUSPENDED@EXAMPLE.TEST')");
  oldWorker.child.kill("SIGTERM");
  expect(await oldWorker.ended).toBe(0);
  // Its mail waits, encrypted by M2.
  await register("waiting");

  // The new version does not start on the old schema.
  const early = m3.run("api", { ...settings, IDENTITY_ACCESS_TOKEN_KEYS: added });
  expect(await early.ended).toBe(1);
  expect(early.output.text).toContain("NOT_READY");

  const tables = (await run<{ name: string }>("SELECT tablename AS name FROM pg_tables WHERE schemaname = 'identity' AND tablename <> '_prisma_migrations' ORDER BY 1")).map(({ name }) => name);
  expect(tables).toHaveLength(13);
  const content = () => Promise.all(tables.map((table) => run(`SELECT '${table}' AS name, count(*)::integer AS n, md5(string_agg(t::text, ',' ORDER BY t::text)) AS hash FROM identity.${table} t`)));
  const before = await content();
  expect(Object.fromEntries(before.flat().map(({ name, n }) => [name, n]))).toMatchObject({ accounts: 5, password_credentials: 5, account_email_claims: 5 });
  for (let i = 0; i < 2; i++) {
    await migrateDatabase(server, filled);
    expect(await content()).toEqual(before);
  }
  expect(await migrations(filled)).toEqual(BOTH);

  // Between the migration and the new version, the processes of M2 still serve.
  await register("between");
  const again = m2.run("worker", settings);
  await again.event("WORKER_STARTED");
  expect(await confirm(await proof("between"))).toBe(204);
  const waitingProof = await proof("waiting");
  again.child.kill("SIGTERM");
  expect(await again.ended).toBe(0);
  // Encrypted by M2, and for the worker of M3.
  await register("late");
  expect((await call(RESEND, { email: "nobody@example.test" })).status).toBe(202);
  const worker = m3.run("worker", { ...settings, IDENTITY_ACCESS_TOKEN_KEYS: added });
  await worker.event("WORKER_STARTED");
  const lateProof = await proof("late");
  oldApi.child.kill("SIGTERM");
  expect(await oldApi.ended).toBe(0);

  const api = m3.run("api", { ...settings, IDENTITY_ACCESS_TOKEN_KEYS: added });
  port = Number((await api.event("API_STARTED"))["port"]);
  const login = (name: string, password = PASSWORD) => call(LOGIN, { email: `${name}@example.test`, password }, PAGE);
  for (const name of ["pending", "waiting", "late"]) expect((await login(name)).status).toBe(400);
  // Proofs that M2 issued: sent before the migration, after it, and by the worker of M3.
  for (const proofToken of [pendingProof, waitingProof, lateProof]) expect(await confirm(proofToken)).toBe(204);
  for (const name of ["active", "restarted", "pending", "waiting", "between", "late"]) {
    const answer = await login(name);
    expect([name, answer.status]).toEqual([name, 200]);
    expect((await send(port, REFRESH, { headers: { ...PAGE, cookie: cookiesOf(answer).join("; ") } })).status).toBe(200);
  }
  expect((await login("suspended")).status).toBe(400);
  expect((await login("restarted", OTHER)).status).toBe(400);
  expect(await run("SELECT count(*)::integer AS n FROM identity.outbox_messages WHERE status IN ('PENDING', 'LEASED')")).toEqual([{ n: 0 }]);
});
