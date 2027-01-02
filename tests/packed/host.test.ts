// API-001, API-003 and API-004: a Host outside the workspace installs the packed packages, compiles against their types, migrates, and serves every profile as its OpenAPI file says.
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
import { BASE, CONFIRM, cookiesOf, CURRENT, FROM_PAGE, LOGIN, LOGOUT, post, REFRESH, REGISTER, send, SESSIONS } from "../../packages/identity-nestjs/test/support.js";
import { admin, bootstrap, query, roleName, urlFor } from "../../packages/identity-prisma/test/server.js";
import { contractOf } from "../contract/contract.js";
import { exampleIn } from "../database/processes.js";

const root = fileURLToPath(new URL("../../", import.meta.url));
const server = inject("server");
const database = `${server.id}_packed`;
const execute = promisify(execFile);
const PASSWORD = "violet harbour lantern";
let host: string;
let smtp: TestSmtpServer;
let example: ReturnType<typeof exampleIn>;

/** What a Host may rely on, and what does not exist before M4. Compiling it is the test. */
const PUBLIC_TYPES = `
import type { AuthenticationResult, IdentityModule, VerifiedPrincipal } from "@kernovale/identity-core";
import type { BffSessions, IdentityTransport } from "@kernovale/identity-nestjs";

export const transports = (sessions: BffSessions): IdentityTransport[] => [{ profile: "NATIVE_TOKEN" }, { profile: "BROWSER_COOKIE", allowedOrigins: [] }, { profile: "WEB_BFF", allowedOrigins: [], sessions }];
// @ts-expect-error A browser profile needs its origins.
export const unprotected: IdentityTransport = { profile: "BROWSER_COOKIE" };
// @ts-expect-error Nobody can make up a principal.
export const forged: VerifiedPrincipal = { accountId: "a", sessionId: "s" };
export const tokenOf = (result: AuthenticationResult): string | undefined => result.kind === "AUTHENTICATED" ? result.session.accessToken : undefined;
// @ts-expect-error A login can also end without a session.
export const unchecked = (result: AuthenticationResult): string => result.session.accessToken;
// @ts-expect-error Needs reauthentication (M4).
export const revokeOther = (identity: IdentityModule) => identity.sessions.revokeOther;
// @ts-expect-error Needs reauthentication (M4).
export const logoutAll = (identity: IdentityModule) => identity.sessions.logoutAll;
`;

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
  await writeFile(join(host, "package.json"), JSON.stringify({ name: "host", private: true, type: "module", dependencies: { ...dependencies, ...packed }, devDependencies: { prisma: devDependencies["prisma"], "@types/node": (await readJson(join(root, "package.json"))).devDependencies["@types/node"] }, overrides }));
  // The CLI would fetch its engine while installing. The migration gets the pinned one.
  await execute("npm", ["install", "--no-audit", "--no-fund", "--ignore-scripts"], { cwd: host });
  // The example is compiled here, so it sees nothing but the types of the packed packages.
  await cp(join(root, "examples/nestjs-api/src"), join(host, "src"), { recursive: true });
  await writeFile(join(host, "src/public-types.ts"), PUBLIC_TYPES);
  await cp(join(root, "tsconfig.base.json"), join(host, "tsconfig.base.json"));
  await writeFile(join(host, "tsconfig.json"), (await readFile(join(root, "examples/nestjs-api/tsconfig.json"), "utf8")).replace("../../", "./"));
  await execute(process.execPath, [join(root, "node_modules/typescript/bin/tsc"), "-p", host], { cwd: host }).catch((error: unknown) => { throw new Error((error as { stdout: string }).stdout); });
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

it("refuses another engine, migrates with the pinned one, registers, activates, and serves every profile", { timeout: 60_000 }, async () => {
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

  const bff = example.run("api", { ...env, WEB_PROFILE: "WEB_BFF" });
  const bffPort = Number((await bff.event("API_STARTED"))["port"]);
  const page = { ...FROM_PAGE, origin: env["WEB_ORIGIN"] ?? "" };
  const mounts = [["BROWSER_COOKIE", port, BASE, page], ["NATIVE_TOKEN", port, "/native/v1/identity", {}], ["WEB_BFF", bffPort, BASE, page]] as const;
  for (const [profile, at, base, origin] of mounts) {
    const { expectDocumented } = contractOf(profile);
    const call = async (path: string, status: number, { method = "POST", headers = {}, body = {} }: { method?: string; headers?: Record<string, string>; body?: object } = {}) => {
      const real = path.replace(BASE, base);
      const answer = method === "GET" ? await send(at, real, { method, headers }) : await post(at, real, body, headers);
      expect([profile, path, answer.status]).toEqual([profile, path, status]);
      expectDocumented(path, answer, method.toLowerCase());
      return answer;
    };
    const account = { email: "owner@example.test", password: PASSWORD };
    // The other client of each mount: a page where no browser belongs, or a request without our header.
    await call(LOGIN, 403, { body: account, headers: profile === "NATIVE_TOKEN" ? page : { origin: page.origin } });
    await call(LOGIN, 400, { body: { ...account, password: "a wrong long password" }, headers: origin });
    const login = await call(LOGIN, 200, { body: account, headers: origin });
    const session = login.json["session"] as { transport: string; accessToken?: string; refreshToken?: string };
    expect(session.transport).toBe(profile);
    expect([session.accessToken !== undefined, session.refreshToken !== undefined, cookiesOf(login).length]).toEqual({ BROWSER_COOKIE: [true, false, 2], NATIVE_TOKEN: [true, true, 0], WEB_BFF: [false, false, 2] }[profile]);

    let headers: Record<string, string> = { ...origin, cookie: cookiesOf(login).join("; "), ...(session.accessToken !== undefined && { authorization: `Bearer ${session.accessToken}` }) };
    let body = {};
    if (profile !== "WEB_BFF") {
      const next = await call(REFRESH, 200, { headers, body: session.refreshToken === undefined ? {} : { refreshToken: session.refreshToken } });
      const { accessToken, refreshToken } = next.json as { accessToken: string; refreshToken?: string };
      headers = { ...origin, cookie: cookiesOf(next).join("; "), authorization: `Bearer ${accessToken}` };
      if (refreshToken !== undefined) body = { refreshToken };
    }
    await call(CURRENT, 200, { method: "GET", headers });
    expect((await call(SESSIONS, 200, { method: "GET", headers })).json["items"]).toHaveLength(1);
    expect((await post(at, "/notes", { text: profile }, headers)).status).toBe(201);
    expect((await send(at, "/notes", { method: "GET", headers })).json["items"]).toContain(profile);
    expect((await send(at, "/notes", { method: "GET" })).status).toBe(401);
    await call(LOGOUT, 204, { headers, body });
    await call(CURRENT, 401, { method: "GET", headers });
    expect((await send(at, "/notes", { method: "GET", headers })).status).toBe(401);
  }
  for (const { child } of [api, bff, worker]) child.kill("SIGTERM");
  expect(await Promise.all([api.ended, bff.ended, worker.ended])).toEqual([0, 0, 0]);
});
