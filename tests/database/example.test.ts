// The reference application as a Host runs it: two processes from the built files, settings only from the environment.
import { execFile, spawn, type ChildProcess } from "node:child_process";
import { connect } from "node:net";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { afterAll, afterEach, beforeAll, expect, it } from "vitest";
import { createSmtpServer, readMail, type TestSmtpServer } from "../../packages/identity-node/test/smtp-server.js";
import { at } from "../../packages/identity-node/test/support.js";
import { CONFIRM, post, REGISTER, send } from "../../packages/identity-nestjs/test/support.js";
import { createDatabase, type TestDatabase } from "../../packages/identity-prisma/test/support.js";

const file = (name: string) => fileURLToPath(new URL(`../../examples/nestjs-api/dist/${name}.js`, import.meta.url));
const EMAIL = "owner@example.test";
const PASSWORD = "violet harbour lantern";
let db: TestDatabase;
let smtp: TestSmtpServer;
const children: ChildProcess[] = [];
beforeAll(async () => { db = await createDatabase(); smtp = await createSmtpServer(); });
afterEach(() => { for (const child of children.splice(0)) child.kill("SIGKILL"); });
afterAll(async () => { await smtp.close(); await db.close(); });

async function environment(): Promise<Record<string, string>> {
  const { stdout } = await promisify(execFile)(process.execPath, [file("create-keys")]);
  return {
    ...Object.fromEntries(stdout.trim().split("\n").map((line) => { const [, name = "", value = ""] = /^(\w+)='(.+)'$/.exec(line) ?? []; return [name, value]; })),
    IDENTITY_DATABASE_URL: db.url("runtime"), IDENTITY_CONFIRMATION_PAGE: "http://localhost:3001/verify", IDENTITY_PRODUCT_WORDS: "Kernovale", IDENTITY_TRUSTED_PROXIES: "none",
    WEB_ORIGIN: "http://localhost:3001", HOST: "127.0.0.1", PORT: "0", SMTP_HOST: "127.0.0.1", SMTP_PORT: String(smtp.port), SMTP_SECURITY: "NONE", MAIL_FROM_NAME: "Kernovale", MAIL_FROM_ADDRESS: "no-reply@kernovale.test",
  };
}
function run(name: string, env: Record<string, string>) {
  const child = spawn(process.execPath, [file(name)], { stdio: ["ignore", "pipe", "pipe"], env });
  children.push(child);
  const output = { text: "" };
  for (const stream of [child.stdout, child.stderr]) stream.on("data", (data: Buffer) => { output.text += data.toString(); });
  const ended = new Promise<number | null>((done) => { child.on("close", done); });
  const event = async (code: string): Promise<Record<string, unknown>> => {
    const find = () => output.text.split("\n").find((line) => line.includes(`"code":"${code}"`));
    await expect.poll(find, { timeout: 15_000 }).toBeDefined();
    return JSON.parse(find() ?? "") as Record<string, unknown>;
  };
  return { child, output, ended, event };
}

it("registers, sends the mail, activates, and stops on SIGTERM", async () => {
  const env = await environment();
  const [api, worker] = [run("api", env), run("worker", env)];
  const started = await api.event("API_STARTED");
  // A Host compares these in its health checks.
  expect((await worker.event("WORKER_STARTED"))["fingerprint"]).toBe(started["workerFingerprint"]);
  const port = Number(started["port"]);
  expect(await send(port, "/health", { method: "GET" })).toMatchObject({ status: 200, json: { status: "ok" } });
  const preflight = await send(port, REGISTER, { method: "OPTIONS", headers: { origin: "http://localhost:3001", "access-control-request-method": "POST", "access-control-request-headers": "content-type" } });
  expect(preflight).toMatchObject({ status: 204, headers: { "access-control-allow-origin": "http://localhost:3001", "access-control-allow-headers": "content-type" } });
  const answer = await post(port, REGISTER, {}, { origin: "http://localhost:3001" });
  expect(answer.headers["access-control-expose-headers"]).toBe("Retry-After");
  expect(preflight.headers["x-powered-by"]).toBeUndefined();
  expect((await post(port, REGISTER, { email: EMAIL, password: PASSWORD })).status).toBe(202);
  await expect.poll(() => smtp.mails.length, { timeout: 15_000 }).toBe(1);
  const proofToken = new URL(/http:\S+/.exec(readMail(at(smtp.mails, 0).data).text)?.[0] ?? "").hash.slice("#proof=".length);
  expect((await post(port, CONFIRM, { verificationAction: "CONFIRM_EXISTING_CREDENTIAL", proofToken, password: PASSWORD })).status).toBe(204);
  expect(await db.query("SELECT status FROM identity.accounts")).toEqual([{ status: "ACTIVE" }]);
  await worker.event("DELIVERED");
  for (const { child } of [api, worker]) child.kill("SIGTERM");
  expect(await Promise.all([api.ended, worker.ended])).toEqual([0, 0]);
  for (const { output } of [api, worker]) for (const secret of [EMAIL, PASSWORD, proofToken, env["IDENTITY_DATABASE_URL"] ?? "", env["IDENTITY_OUTBOX_KEYS"] ?? ""]) expect(output.text).not.toContain(secret);
});

it("stops although a client sent only half a request", async () => {
  const api = run("api", await environment());
  const socket = connect(Number((await api.event("API_STARTED"))["port"]), "127.0.0.1").on("error", () => undefined);
  socket.write(`POST ${REGISTER} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{`);
  await new Promise((done) => setTimeout(done, 200));
  api.child.kill("SIGTERM");
  expect(await api.ended).toBe(0);
  expect(api.output.text).toContain("API_STOPPED");
});

it.each([
  ["api", "WEB_ORIGIN", "*", "WEB_ORIGIN INVALID"], ["api", "WEB_ORIGIN", "http://localhost:3001/", "WEB_ORIGIN INVALID"], ["api", "WEB_ORIGIN", "null", "WEB_ORIGIN INVALID"],
  ["api", "IDENTITY_TRUSTED_PROXIES", undefined, "IDENTITY_TRUSTED_PROXIES MISSING"], ["api", "IDENTITY_TRUSTED_PROXIES", "0.0.0.0/0", "trustedProxies INVALID"],
  ["api", "IDENTITY_VERIFICATION_MODE", "NONE", "verification.mode INVALID"], ["api", "IDENTITY_OUTBOX_KEYS", "[{secret", "IDENTITY_OUTBOX_KEYS INVALID"], ["worker", "SMTP_HOST", "smtp.example.test", "mail.security INVALID"],
] as const)("%s refuses to start with %s=%s", async (name, variable, value, message) => {
  const env = await environment();
  if (value === undefined) Reflect.deleteProperty(env, variable); else env[variable] = value;
  const { ended, output } = run(name, env);
  expect(await ended).toBe(1);
  expect(output.text).toContain(message);
  expect(output.text).not.toContain("secret");
});
it("refuses a database role with too many rights", async () => {
  const { ended, output } = run("api", { ...await environment(), IDENTITY_DATABASE_URL: db.url("admin") });
  expect(await ended).toBe(1);
  expect(output.text).toContain("database.role INVALID");
  expect(output.text).not.toContain(db.url("admin"));
});
