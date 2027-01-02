// API-004: a Host outside the workspace installs the packed packages, migrates, registers, activates and signs in.
import { execFile } from "node:child_process";
import { cp, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { afterAll, beforeAll, expect, inject, it } from "vitest";
import { parse } from "yaml";
import { createSmtpServer, readMail, type TestSmtpServer } from "../../packages/identity-node/test/smtp-server.js";
import { at } from "../../packages/identity-node/test/support.js";
import { CONFIRM, cookiesOf, FROM_PAGE, LOGIN, post, REFRESH, REGISTER, send } from "../../packages/identity-nestjs/test/support.js";
import { admin, bootstrap, query, roleName, urlFor } from "../../packages/identity-prisma/test/server.js";
import { exampleIn } from "../database/processes.js";

const root = fileURLToPath(new URL("../../", import.meta.url));
const server = inject("server");
const database = `${server.id}_packed`;
const execute = promisify(execFile);
const PASSWORD = "violet harbour lantern";
let host: string;
let smtp: TestSmtpServer;
let example: ReturnType<typeof exampleIn>;

interface Manifest { version: string; dependencies: Record<string, string>; devDependencies: Record<string, string> }
const readJson = async (file: string) => JSON.parse(await readFile(file, "utf8")) as Manifest;

beforeAll(async () => {
  host = await mkdtemp(join(tmpdir(), "identity-host-"));
  await mkdir(join(host, "packed"));
  const names = ["core", "nestjs", "node", "prisma"].map((name) => `identity-${name}`);
  await Promise.all(names.map((name) => execute("pnpm", ["pack", "--pack-destination", join(host, "packed")], { cwd: join(root, "packages", name) })));
  const files = await readdir(join(host, "packed"));
  const packed = Object.fromEntries(names.map((name) => [`@kernovale/${name}`, `file:packed/${files.find((file) => file.includes(name)) ?? "missing"}`]));
  const { dependencies } = await readJson(join(root, "examples/nestjs-api/package.json"));
  const { devDependencies } = await readJson(join(root, "packages/identity-prisma/package.json"));
  const { overrides } = parse(await readFile(join(root, "pnpm-workspace.yaml"), "utf8")) as { overrides: Record<string, string> };
  await writeFile(join(host, "package.json"), JSON.stringify({ name: "host", private: true, type: "module", dependencies: { ...dependencies, ...packed }, devDependencies: { prisma: devDependencies["prisma"] }, overrides }));
  // The CLI would fetch its engine while installing. The migration gets the pinned one.
  await execute("npm", ["install", "--no-audit", "--no-fund", "--ignore-scripts"], { cwd: host });
  await cp(join(root, "examples/nestjs-api/dist"), join(host, "dist"), { recursive: true });
  await bootstrap(server, database);
  smtp = await createSmtpServer();
  example = exampleIn(host);
}, 180_000);
afterAll(async () => {
  example.kill();
  await smtp.close();
  await admin(`DROP DATABASE IF EXISTS ${database} WITH (FORCE)`);
  await rm(host, { recursive: true, force: true });
});

const migrate = (enginePath: string) => execute(process.execPath, [join(host, "node_modules/.bin/identity-migrate")], { cwd: host, env: {
  ...process.env, IDENTITY_MIGRATION_URL: urlFor(server, "migrator", database), IDENTITY_RUNTIME_ROLE: roleName(server, "runtime"), IDENTITY_MAINTENANCE_ROLE: roleName(server, "maintenance"), PRISMA_SCHEMA_ENGINE_BINARY: enginePath } });
const tables = () => query(urlFor(server, "admin", database), "SELECT 1 FROM pg_tables WHERE schemaname = 'identity'");

it("installs one copy of Core, and the patched packages of the Prisma CLI", async () => {
  const { stdout } = await execute("npm", ["ls", "--all", "--parseable", "@kernovale/identity-core", "effect", "mysql2"], { cwd: host });
  const found = [...new Set(stdout.trim().split("\n").map((path) => path.split("node_modules/").at(-1) ?? ""))];
  expect(stdout.match(/identity-core$/gm)).toHaveLength(1);
  const { overrides } = parse(await readFile(join(root, "pnpm-workspace.yaml"), "utf8")) as { overrides: Record<string, string> };
  for (const [name, version] of Object.entries(overrides)) {
    expect(found).toContain(name);
    expect((await readJson(join(host, "node_modules", name, "package.json"))).version).toBe(version);
  }
});

it("refuses another engine, migrates with the pinned one, and then registers, activates and signs in", async () => {
  await expect(migrate(process.execPath)).rejects.toMatchObject({ code: 1, stderr: expect.stringContaining("not the pinned one") as string });
  expect(await tables()).toEqual([]);
  await migrate(server.enginePath);
  expect((await tables()).length).toBeGreaterThan(12);

  const env = await example.environment(urlFor(server, "runtime", database), smtp.port);
  const [api, worker] = [example.run("api", env), example.run("worker", env)];
  const port = Number((await api.event("API_STARTED"))["port"]);
  await worker.event("WORKER_STARTED");
  expect((await post(port, REGISTER, { email: "owner@example.test", password: PASSWORD })).status).toBe(202);
  await expect.poll(() => smtp.mails.length, { timeout: 15_000 }).toBe(1);
  const proofToken = new URL(/http:\S+/.exec(readMail(at(smtp.mails, 0).data).text)?.[0] ?? "").hash.slice("#proof=".length);
  expect((await post(port, CONFIRM, { verificationAction: "CONFIRM_EXISTING_CREDENTIAL", proofToken, password: PASSWORD })).status).toBe(204);
  expect(await query(urlFor(server, "admin", database), "SELECT status FROM identity.accounts")).toEqual([{ status: "ACTIVE" }]);
  const page = { ...FROM_PAGE, origin: "http://localhost:3001" };
  const login = await post(port, LOGIN, { email: "owner@example.test", password: PASSWORD }, page);
  expect(login.status).toBe(200);
  const next = await send(port, REFRESH, { headers: { ...page, cookie: cookiesOf(login).join("; ") } });
  expect((await send(port, "/notes", { method: "GET", headers: { authorization: `Bearer ${String(next.json["accessToken"])}` } })).json).toEqual({ items: [] });
  for (const { child } of [api, worker]) child.kill("SIGTERM");
  expect(await Promise.all([api.ended, worker.ended])).toEqual([0, 0]);
});
