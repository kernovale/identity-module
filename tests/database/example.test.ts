// The reference application as a Host runs it: two processes from the built files, settings only from the environment.
import { connect } from "node:net";
import { afterAll, afterEach, beforeAll, expect, it } from "vitest";
import { createSmtpServer, readMail, type TestSmtpServer } from "../../packages/identity-node/test/smtp-server.js";
import { at } from "../../packages/identity-node/test/support.js";
import { CONFIRM, cookiesOf, CURRENT, LOGIN, LOGOUT, post, REFRESH, REGISTER, send, type Answer } from "../../packages/identity-nestjs/test/support.js";
import { createDatabase, type TestDatabase } from "../../packages/identity-prisma/test/support.js";
import { exampleIn } from "./processes.js";

const EMAIL = "owner@example.test";
const PASSWORD = "violet harbour lantern";
let db: TestDatabase;
let smtp: TestSmtpServer;
beforeAll(async () => { db = await createDatabase(); smtp = await createSmtpServer(); });
afterEach(() => { example.kill(); });
afterAll(async () => { await smtp.close(); await db.close(); });

const example = exampleIn();
const environment = () => example.environment(db.url("runtime"), smtp.port);
const { run } = example;
/** What the page of the web application sends. */
const PAGE = { origin: "http://localhost:3001", "x-identity-csrf": "1" };

it("registers, sends the mail, activates, and stops on SIGTERM", async () => {
  const env = await environment();
  const [api, worker] = [run("api", env), run("worker", env)];
  const started = await api.event("API_STARTED");
  // A Host compares these in its health checks.
  expect((await worker.event("WORKER_STARTED"))["fingerprint"]).toBe(started["workerFingerprint"]);
  const port = Number(started["port"]);
  expect(await send(port, "/health", { method: "GET" })).toMatchObject({ status: 200, json: { status: "ok" } });
  const preflight = await send(port, REGISTER, { method: "OPTIONS", headers: { origin: "http://localhost:3001", "access-control-request-method": "POST", "access-control-request-headers": "content-type" } });
  expect(preflight).toMatchObject({ status: 204, headers: { "access-control-allow-origin": "http://localhost:3001", "access-control-allow-headers": "Content-Type,Authorization,X-Identity-CSRF", "access-control-allow-credentials": "true" } });
  const answer = await post(port, REGISTER, {}, { origin: "http://localhost:3001" });
  expect(answer.headers["access-control-expose-headers"]).toBe("Retry-After");
  expect(preflight.headers["x-powered-by"]).toBeUndefined();
  expect((await post(port, REGISTER, { email: EMAIL, password: PASSWORD })).status).toBe(202);
  await expect.poll(() => smtp.mails.length, { timeout: 15_000 }).toBe(1);
  const proofToken = new URL(/http:\S+/.exec(readMail(at(smtp.mails, 0).data).text)?.[0] ?? "").hash.slice("#proof=".length);
  expect((await post(port, CONFIRM, { verificationAction: "CONFIRM_EXISTING_CREDENTIAL", proofToken, password: PASSWORD })).status).toBe(204);
  expect(await db.query("SELECT status FROM identity.accounts")).toEqual([{ status: "ACTIVE" }]);

  // The web application on another port, and a mobile application.
  const secrets: string[] = [];
  const bearer = ({ json }: Answer) => { const { accessToken } = (json["session"] ?? json) as { accessToken: string }; secrets.push(accessToken); return { authorization: `Bearer ${accessToken}` }; };
  const web = await post(port, LOGIN, { email: EMAIL, password: PASSWORD }, PAGE);
  expect(web).toMatchObject({ status: 200, headers: { "access-control-allow-origin": PAGE.origin, "access-control-allow-credentials": "true" } });
  const next = await send(port, REFRESH, { headers: { ...PAGE, cookie: cookiesOf(web).join("; ") } });
  expect(next.status).toBe(200);
  const native = await post(port, LOGIN.replace("/api/", "/native/"), { email: EMAIL, password: PASSWORD });
  expect(native.json).toMatchObject({ session: { transport: "NATIVE_TOKEN" } });
  // Both are the same user, so both see the notes of this user.
  expect(await post(port, "/notes", { text: "milk" }, bearer(next))).toMatchObject({ status: 201 });
  expect((await send(port, "/notes", { method: "GET", headers: bearer(native) })).json).toEqual({ items: ["milk"] });
  expect(await send(port, "/notes", { method: "GET" })).toMatchObject({ status: 401, json: { code: "SESSION_INVALID" } });
  expect((await post(port, "/notes", { text: 1 }, bearer(next))).status).toBe(400);
  secrets.push(...cookiesOf(web).map((cookie) => cookie.split("=")[1] ?? ""));
  await worker.event("DELIVERED");
  for (const { child } of [api, worker]) child.kill("SIGTERM");
  expect(await Promise.all([api.ended, worker.ended])).toEqual([0, 0]);
  for (const { output } of [api, worker]) for (const secret of [EMAIL, PASSWORD, proofToken, env["IDENTITY_DATABASE_URL"] ?? "", env["IDENTITY_OUTBOX_KEYS"] ?? "", env["IDENTITY_ACCESS_TOKEN_KEYS"] ?? "", ...secrets]) expect(output.text).not.toContain(secret);
});

it("as a BFF, gives the browser one cookie and no token", async () => {
  const api = run("api", { ...await environment(), WEB_PROFILE: "WEB_BFF" });
  const port = Number((await api.event("API_STARTED"))["port"]);
  const login = await post(port, LOGIN, { email: EMAIL, password: PASSWORD }, PAGE);
  expect(login.json).toEqual({ kind: "AUTHENTICATED", session: { transport: "WEB_BFF" } });
  expect(login.headers["access-control-allow-origin"]).toBeUndefined();
  const cookie = cookiesOf(login).find((item) => item.startsWith("__Host-identity_bff=")) ?? "";
  expect((await send(port, CURRENT, { method: "GET", headers: { cookie } })).status).toBe(200);
  expect(await post(port, "/notes", { text: "milk" }, { cookie })).toMatchObject({ status: 403, json: { code: "CSRF_REJECTED" } });
  expect((await post(port, "/notes", { text: "milk" }, { ...PAGE, cookie })).status).toBe(201);
  expect((await send(port, LOGOUT, { headers: { ...PAGE, cookie } })).status).toBe(204);
  expect((await send(port, "/notes", { method: "GET", headers: { cookie } })).status).toBe(401);
  expect((await send(port, LOGIN.replace("/api/", "/native/"))).status).toBe(404);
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
  ["api", "WEB_ORIGIN", "*", "transport.allowedOrigins INVALID"], ["api", "WEB_ORIGIN", "http://localhost:3001/", "transport.allowedOrigins INVALID"], ["api", "WEB_ORIGIN", "null", "transport.allowedOrigins INVALID"], ["api", "WEB_PROFILE", "NATIVE_TOKEN", "WEB_PROFILE INVALID"],
  ["api", "IDENTITY_TRUSTED_PROXIES", undefined, "IDENTITY_TRUSTED_PROXIES MISSING"], ["api", "IDENTITY_TRUSTED_PROXIES", "0.0.0.0/0", "trustedProxies INVALID"],
  ["api", "IDENTITY_VERIFICATION_MODE", "NONE", "verification.mode INVALID"], ["api", "IDENTITY_OUTBOX_KEYS", "[{secret", "IDENTITY_OUTBOX_KEYS INVALID"],
  ["api", "IDENTITY_ACCESS_TOKEN_KEYS", "[{secret", "IDENTITY_ACCESS_TOKEN_KEYS INVALID"], ["api", "IDENTITY_ACCESS_TOKEN_KEYS", '[{"usableUntil":null}]', "IDENTITY_ACCESS_TOKEN_KEYS INVALID"], ["api", "IDENTITY_ACCESS_TOKEN_KEYS", '[{"usableUntil":"2027-01-01T00:00"}]', "IDENTITY_ACCESS_TOKEN_KEYS INVALID"], ["api", "IDENTITY_ACCESS_TOKEN_KEYS", '[{"usableUntil":"2027-02-30T10:00:00Z"}]', "IDENTITY_ACCESS_TOKEN_KEYS INVALID"], ["api", "IDENTITY_TOKEN_ISSUER", "http://identity.example.test", "accessTokens.issuer INVALID"], ["api", "IDENTITY_TOKEN_AUDIENCE", undefined, "IDENTITY_TOKEN_AUDIENCE MISSING"],
  ["worker", "SMTP_HOST", "smtp.example.test", "mail.security INVALID"],
] as const)("%s refuses to start with %s=%s", async (name, variable, value, message) => {
  const env = await environment();
  if (value === undefined) Reflect.deleteProperty(env, variable); else env[variable] = value;
  const { ended, output } = run(name, env);
  expect(await ended).toBe(1);
  expect(output.text).toContain(message);
  expect(output.text).not.toContain("secret");
});
it.each([["127.0.0.1:1", "", "IdentityUnavailableError"], ["db.example.test", "", "TypeError"]])("prints only the name of an unexpected error, database on %s%s", async (host, params, name) => {
  const { ended, output } = run("api", { ...await environment(), IDENTITY_DATABASE_URL: `postgresql://u:hunter2@${host}/db${params}` });
  expect(await ended).toBe(1);
  expect(output.text.trim()).toBe(`start failed: ${name}`);
});
it("refuses a default role that does not exist", async () => {
  const { ended, output } = run("api", { ...await environment(), IDENTITY_DEFAULT_ROLE: "NO_SUCH_ROLE" });
  expect(await ended).toBe(1);
  expect(output.text).toContain("defaultRole");
});
it("refuses a database role with too many rights", async () => {
  const { ended, output } = run("api", { ...await environment(), IDENTITY_DATABASE_URL: db.url("admin") });
  expect(await ended).toBe(1);
  expect(output.text).toContain("database.role INVALID");
  expect(output.text).not.toContain(db.url("admin"));
});
