import { once } from "node:events";
import { createServer, IncomingMessage, request, type RequestListener, type Server, type ServerResponse } from "node:http";
import { connect, Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Body, Controller, ForbiddenException, Get, HttpException, Inject, Module, Post, UnauthorizedException, VersioningType, type CanActivate, type INestApplication } from "@nestjs/common";
import { APP_GUARD, NestFactory } from "@nestjs/core";
import { IdentityUnavailableError, type IdentityModule } from "@kernovale/identity-core";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AccessGuard, IDENTITY, IdentityNestModule, Public, useIdentityHttp } from "../src/index.js";
import { contextOf } from "../src/context.js";
import { RegistrationController } from "../src/registration.controller.js";
import { BASE, closeAll, CONFIRM, fakeIdentity, post, REGISTER, RESEND, running, send, start, transportOf } from "./support.js";

afterEach(closeAll);
const EMAIL = "owner@example.test";
const PASSWORD = "violet harbour lantern";
const SECRET = "do-not-repeat-this-value";
const TRACE = /^[0-9a-f-]{36}$/;
const problem = (status: number, code: string, title: string, errors?: unknown) =>
  ({ type: `urn:kernovale:identity:error:${code.toLowerCase().replaceAll("_", "-")}`, title, status, code, traceId: expect.stringMatching(TRACE) as unknown, ...(errors !== undefined && { errors }) });
const invalid = (...errors: [string, string][]) => problem(400, "VALIDATION_FAILED", "Validation failed", errors.map(([field, reason]) => ({ field, reason })));
const NOT_FOUND = problem(404, "RESOURCE_NOT_FOUND", "Resource not found");
const addParser = (app: INestApplication) => { (app as INestApplication & { useBodyParser(type: string): void }).useBodyParser("json"); };
const INTERNAL = problem(500, "INTERNAL_ERROR", "Internal error");

describe("the three routes", () => {
  it("register and resend answer 202 with the same body, confirm answers 204 without one", async () => {
    const { identity, register, resend, confirm } = fakeIdentity();
    const { port, events } = await start(identity);
    const accepted = [await post(port, REGISTER, { email: EMAIL, password: PASSWORD }), await post(port, RESEND, { email: EMAIL })];
    for (const answer of accepted) {
      expect(answer.status).toBe(202);
      expect(answer.json).toEqual({ message: "If eligible, further instructions will be sent." });
      expect(answer.headers).toMatchObject({ "cache-control": "no-store", "x-content-type-options": "nosniff", "content-type": "application/json; charset=utf-8" });
    }
    const done = await post(port, CONFIRM, { verificationAction: "CONFIRM_EXISTING_CREDENTIAL", proofToken: "proof", password: PASSWORD });
    expect(done).toMatchObject({ status: 204, text: "", headers: { "cache-control": "no-store", "x-content-type-options": "nosniff" } });
    expect(done.headers["content-type"]).toBeUndefined();
    const context = { ipAddress: "127.0.0.1", traceId: expect.stringMatching(TRACE) as unknown };
    expect(register.mock.calls).toEqual([[{ email: EMAIL, password: PASSWORD }, context]]);
    expect(resend.mock.calls).toEqual([[{ email: EMAIL }, context]]);
    expect(confirm.mock.calls).toEqual([[{ proofToken: "proof", action: "CONFIRM_EXISTING_CREDENTIAL", password: PASSWORD }, context]]);
    expect(events).toEqual([]);
  });
  it("sets no cookie and gives every request its own trace ID, whatever the client sends", async () => {
    const { identity, register } = fakeIdentity();
    const { port } = await start(identity);
    const answers = [1, 2].map(() => post(port, REGISTER, { email: EMAIL, password: PASSWORD }, { "x-request-id": "mine", "x-trace-id": "mine", traceparent: "mine" }));
    for (const { headers } of await Promise.all(answers)) expect(headers["set-cookie"]).toBeUndefined();
    const ids = register.mock.calls.map(([, { traceId }]) => traceId);
    expect(new Set(ids).size).toBe(2);
    expect(ids).not.toContain("mine");
  });
  it("ignores a query string", async () => {
    const { identity, register } = fakeIdentity();
    const { port } = await start(identity);
    expect((await post(port, `${REGISTER}?email=other@example.test`, { email: EMAIL, password: PASSWORD })).status).toBe(202);
    expect(register.mock.calls[0]?.[0]).toEqual({ email: EMAIL, password: PASSWORD });
  });
  it.each([
    [{ verificationAction: "RESTART_REGISTRATION", proofToken: "p", newPassword: PASSWORD }, { action: "RESTART_REGISTRATION", proofToken: "p", newPassword: PASSWORD }],
    [{ verificationAction: "CONFIRM_EXISTING_CREDENTIAL", email: EMAIL, code: "123456", password: PASSWORD }, { action: "CONFIRM_EXISTING_CREDENTIAL", email: EMAIL, code: "123456", password: PASSWORD }],
    [{ verificationAction: "RESTART_REGISTRATION", email: EMAIL, code: "123456", newPassword: PASSWORD }, { action: "RESTART_REGISTRATION", email: EMAIL, code: "123456", newPassword: PASSWORD }],
  ])("passes on %o", async (body, command) => {
    const { identity, confirm } = fakeIdentity();
    const { port } = await start(identity);
    expect((await post(port, CONFIRM, body)).status).toBe(204);
    expect(confirm.mock.calls[0]?.[0]).toEqual(command);
  });
});

describe("refusals of Core", () => {
  const confirmation = { verificationAction: "CONFIRM_EXISTING_CREDENTIAL", proofToken: "p", password: PASSWORD };
  const byCode = { verificationAction: "CONFIRM_EXISTING_CREDENTIAL", email: EMAIL, code: "1", password: PASSWORD };
  it.each(["INVALID_CHALLENGE", "AUTHENTICATION_FAILED"] as const)("%s is a plain 400", async (code) => {
    const { identity, confirm } = fakeIdentity();
    confirm.mockResolvedValue({ ok: false, error: { code } });
    const { port, events } = await start(identity);
    const answer = await post(port, CONFIRM, confirmation);
    expect(answer.headers).toMatchObject({ "content-type": "application/problem+json", "cache-control": "no-store", "x-content-type-options": "nosniff" });
    expect(answer.json).toEqual(problem(400, code, code === "INVALID_CHALLENGE" ? "Invalid challenge" : "Authentication failed"));
    expect(events).toEqual([]);
  });
  it("429 tells when to come back", async () => {
    const { identity, register } = fakeIdentity();
    register.mockResolvedValue({ ok: false, error: { code: "RATE_LIMIT_EXCEEDED", retryAfterSeconds: 42 } });
    const { port } = await start(identity);
    const answer = await post(port, REGISTER, { email: EMAIL, password: PASSWORD });
    expect(answer.headers["retry-after"]).toBe("42");
    expect(answer.json).toEqual(problem(429, "RATE_LIMIT_EXCEEDED", "Too many requests"));
  });
  it.each([[confirmation, "proofToken"], [byCode, "code"]])("names the proof as the client did: %#", async (body, field) => {
    const { identity, confirm } = fakeIdentity();
    confirm.mockResolvedValue({ ok: false, error: { code: "VALIDATION_FAILED", issues: [{ field: "proof", reason: "WRONG_MODE" }] } });
    const { port } = await start(identity);
    expect((await post(port, CONFIRM, body)).json).toEqual(invalid([field, "WRONG_MODE"]));
  });
  it("lists every reason", async () => {
    const { identity, register } = fakeIdentity();
    register.mockResolvedValue({ ok: false, error: { code: "VALIDATION_FAILED", issues: [{ field: "email", reason: "MALFORMED" }, { field: "password", reason: "TOO_SHORT" }] } });
    const { port } = await start(identity);
    expect((await post(port, REGISTER, { email: "x", password: "y" })).json).toEqual(invalid(["email", "MALFORMED"], ["password", "TOO_SHORT"]));
  });
});

describe("failures", () => {
  it("an outage is 503, with the reason only for operations", async () => {
    const { identity, register } = fakeIdentity();
    register.mockRejectedValue(new IdentityUnavailableError("DATABASE_UNAVAILABLE", { cause: new Error(SECRET) }));
    const { port, events } = await start(identity);
    const { json, text } = await post(port, REGISTER, { email: EMAIL, password: PASSWORD });
    expect(json).toEqual(problem(503, "IDENTITY_UNAVAILABLE", "Service unavailable"));
    expect(text).not.toMatch(/DATABASE|do-not/);
    expect(events).toEqual([{ code: "IDENTITY_UNAVAILABLE", reason: "DATABASE_UNAVAILABLE", traceId: json["traceId"] }]);
  });
  it.each([["an error", new TypeError(`${SECRET}\n    at ${SECRET}\nat ${SECRET} (x)`), "TypeError"], ["something else", SECRET, "string"]])("%s is a 500 that repeats nothing", async (_, error, name) => {
    const { identity, register } = fakeIdentity();
    register.mockRejectedValue(error);
    const { port, events } = await start(identity);
    const { json, text } = await post(port, REGISTER, { email: EMAIL, password: PASSWORD });
    expect(json).toEqual(INTERNAL);
    expect(text + JSON.stringify(events)).not.toContain(SECRET);
    expect(events).toEqual([{ code: "INTERNAL_ERROR", error: name, traceId: json["traceId"], frames: expect.any(Array) as unknown }]);
    if (name === "TypeError") expect(JSON.stringify(events)).toContain("http.test.ts");
  });
});

describe("mistakes of the Host do not end the process", () => {
  // Vitest fails the run on an unhandled rejection.
  it("middleware that answers and still goes on", async () => {
    const { identity, register } = fakeIdentity();
    const { port } = await start(identity, { before: (app) => { app.use((_: unknown, response: ServerResponse, next: () => void) => { response.end("done"); next(); }); } });
    expect((await post(port, REGISTER, { email: EMAIL, password: PASSWORD })).text).toBe("done");
    expect(register).not.toHaveBeenCalled();
  });
  it.each([["throws", () => { throw new Error("observer"); }], ["rejects", () => Promise.reject(new Error("observer"))]])("an observer that %s, before and in the controllers", async (_, observe) => {
    const { identity, register } = fakeIdentity();
    register.mockRejectedValue(new Error("x"));
    for (const before of [addParser, undefined]) {
      const { port } = await start(identity, { observe, ...(before && { before }) });
      expect((await post(port, REGISTER, { email: EMAIL, password: PASSWORD })).json).toEqual(INTERNAL);
    }
  });
  it("names the code of a database error, and nothing that only looks like one", async () => {
    const { identity, register } = fakeIdentity();
    const { port, events } = await start(identity);
    for (const code of ["23514", "ERR_INVALID_ARG_TYPE", "123456", SECRET, 5]) {
      register.mockRejectedValueOnce(Object.assign(new Error(SECRET), { code }));
      await post(port, REGISTER, { email: EMAIL, password: PASSWORD });
    }
    expect(events.map((event) => "errorCode" in event && event.errorCode)).toEqual(["23514", "ERR_INVALID_ARG_TYPE", false, false, false]);
  });
});

describe("bodies", () => {
  const refused: [string, string, unknown, [string, string][]][] = [
    ["text that is no JSON", REGISTER, `{"password":"${SECRET}"`, [["body", "MALFORMED"]]],
    ["nothing", REGISTER, "", [["body", "MALFORMED"]]],
    ["a list", REGISTER, [EMAIL, PASSWORD], [["body", "MALFORMED"]]],
    ["null", REGISTER, null, [["body", "MALFORMED"]]],
    ["a text", REGISTER, `"${SECRET}"`, [["body", "MALFORMED"]]],
    ["an empty object", REGISTER, {}, [["email", "REQUIRED"], ["password", "REQUIRED"]]],
    ["other types", REGISTER, { email: [EMAIL], password: { length: 20 } }, [["email", "MALFORMED"], ["password", "MALFORMED"]]],
    ["null and an empty text", REGISTER, { email: null, password: "" }, [["email", "MALFORMED"], ["password", "MALFORMED"]]],
    ["a field too many", REGISTER, { email: EMAIL, password: PASSWORD, [SECRET]: SECRET, role: "admin" }, [["body", "UNKNOWN_FIELD"]]],
    ["__proto__", REGISTER, `{"email":"${EMAIL}","password":"${PASSWORD}","__proto__":{"x":1}}`, [["body", "UNKNOWN_FIELD"]]],
    ["fields that only the prototype has", REGISTER, '{"__proto__":{"email":"a@b.test","password":"x"}}', [["body", "UNKNOWN_FIELD"], ["email", "REQUIRED"], ["password", "REQUIRED"]]],
    ["a mode chosen by the caller", RESEND, { email: EMAIL, mode: "OTP" }, [["body", "UNKNOWN_FIELD"]]],
    ["no action", CONFIRM, { proofToken: "p", password: PASSWORD }, [["verificationAction", "REQUIRED"]]],
    ["an unknown action", CONFIRM, { verificationAction: SECRET, proofToken: "p", password: PASSWORD }, [["verificationAction", "MALFORMED"]]],
    ["a proof alone", CONFIRM, { verificationAction: "CONFIRM_EXISTING_CREDENTIAL", proofToken: "p" }, [["password", "REQUIRED"]]],
    ["the password of the other action", CONFIRM, { verificationAction: "RESTART_REGISTRATION", proofToken: "p", password: PASSWORD }, [["body", "UNKNOWN_FIELD"], ["newPassword", "REQUIRED"]]],
    ["both passwords", CONFIRM, { verificationAction: "RESTART_REGISTRATION", proofToken: "p", password: PASSWORD, newPassword: PASSWORD }, [["body", "UNKNOWN_FIELD"]]],
    ["both proofs", CONFIRM, { verificationAction: "CONFIRM_EXISTING_CREDENTIAL", proofToken: "p", email: EMAIL, code: "123456", password: PASSWORD }, [["body", "UNKNOWN_FIELD"]]],
    ["a code without an address", CONFIRM, { verificationAction: "CONFIRM_EXISTING_CREDENTIAL", code: "123456", password: PASSWORD }, [["email", "REQUIRED"]]],
    ["no proof", CONFIRM, { verificationAction: "CONFIRM_EXISTING_CREDENTIAL", password: PASSWORD }, [["proofToken", "REQUIRED"]]],
  ];
  it.each(refused)("refuses %s without asking Core", async (_, path, body, errors) => {
    const { identity, register, resend, confirm } = fakeIdentity();
    const { port, events } = await start(identity);
    const answer = await post(port, path, body);
    expect(answer.json).toEqual(invalid(...errors));
    expect(answer.text).not.toContain(SECRET);
    for (const call of [register, resend, confirm]) expect(call).not.toHaveBeenCalled();
    expect(events).toEqual([]);
  });
  it("names the missing fields of the mode that the deployment uses", async () => {
    const { port } = await start(fakeIdentity({ verification: { mode: "OTP" } }).identity);
    expect((await post(port, CONFIRM, { verificationAction: "CONFIRM_EXISTING_CREDENTIAL", password: PASSWORD })).json).toEqual(invalid(["email", "REQUIRED"], ["code", "REQUIRED"]));
  });
  it("leaves a proof of the wrong mode to Core", async () => {
    const { identity, confirm } = fakeIdentity({ verification: { mode: "OTP" } });
    const { port } = await start(identity);
    await post(port, CONFIRM, { verificationAction: "CONFIRM_EXISTING_CREDENTIAL", proofToken: "p", password: PASSWORD });
    expect(confirm.mock.calls[0]?.[0]).toMatchObject({ proofToken: "p" });
  });
  it("refuses bytes that are not UTF-8 instead of changing a password", async () => {
    const { identity, register } = fakeIdentity();
    const { port } = await start(identity);
    const chunks = [`{"email":"${EMAIL}","password":"${PASSWORD}`, Buffer.from([0xff]), '"}'];
    expect((await send(port, REGISTER, { headers: { "content-type": "application/json" }, chunks })).json).toEqual(invalid(["body", "MALFORMED"]));
    expect(register).not.toHaveBeenCalled();
  });
  it("does not trim or change a value", async () => {
    const { identity, register } = fakeIdentity();
    const { port } = await start(identity);
    const password = "  ünï\u0301code \u{1f600} ";
    await post(port, REGISTER, { email: " A@b.test ", password }, { "content-type": 'application/json; charset="UTF-8"' });
    expect(register.mock.calls[0]?.[0]).toEqual({ email: " A@b.test ", password });
  });
  it.each([
    ["no type", {}], ["a form", { "content-type": "application/x-www-form-urlencoded" }], ["plain text", { "content-type": "text/plain" }],
    ["a longer name", { "content-type": "application/jsonx" }], ["JSON in the parameters", { "content-type": "text/plain; x=application/json" }],
    ["another charset", { "content-type": "application/json; charset=utf-16" }], ["compression", { "content-type": "application/json", "content-encoding": "gzip" }],
  ])("415 for %s", async (_, headers) => {
    const { identity, register } = fakeIdentity();
    const { port } = await start(identity);
    const answer = await send(port, REGISTER, { headers, chunks: [JSON.stringify({ email: EMAIL, password: PASSWORD })] });
    expect(answer.json).toEqual(problem(415, "VALIDATION_FAILED", "Validation failed"));
    expect(register).not.toHaveBeenCalled();
  });
  describe("size", () => {
    const json = (length: number) => { const start = `{"email":"${EMAIL}","password":"`; return `${start}${"x".repeat(length - start.length - 2)}"}`; };
    it("the longest valid request fits, also when every character is escaped", async () => {
      const { identity, register } = fakeIdentity();
      const { port } = await start(identity);
      const body = `{"email":"${"\\u0061".repeat(254)}","password":"${"\\u0061".repeat(2048)}"}`;
      expect((await post(port, REGISTER, body)).status).toBe(202);
      expect(register.mock.calls[0]?.[0].password).toHaveLength(2048);
    });
    it.each([[16_384, 202], [16_385, 413], [500_000, 413]])("%i bytes: %i, with and without an announced length", async (length, status) => {
      const { identity, register } = fakeIdentity();
      const { port, events } = await start(identity);
      const text = json(length);
      // With "close", the server ends the connection while the client still sends, and the client may not see the answer.
      const headers = { "content-type": "application/json", connection: "keep-alive" };
      const answers = [await send(port, REGISTER, { headers: { ...headers, "content-length": String(length) }, chunks: [text] }), await send(port, REGISTER, { headers, chunks: [text.slice(0, 9000), text.slice(9000)] })];
      for (const answer of answers) {
        expect(answer.status).toBe(status);
        if (status === 413) expect(answer.json).toEqual(problem(413, "VALIDATION_FAILED", "Validation failed"));
      }
      expect(register).toHaveBeenCalledTimes(status === 413 ? 0 : 2);
      expect(events).toEqual([]);
    });
  });
  it.each([["413", REGISTER, "application/json"], ["415", REGISTER, "text/plain"], ["404", `${BASE}/x`, "application/json"]])("ends the connection of a client that goes on sending after a %s", async (status, path, type) => {
    const { port } = await start(fakeIdentity().identity);
    const socket = connect(port, "127.0.0.1");
    let answer = "";
    socket.on("data", (data) => { answer += data.toString(); }).on("error", () => undefined);
    const closed = new Promise((done) => socket.on("close", done));
    socket.write(`POST ${path} HTTP/1.1\r\nHost: x\r\nContent-Type: ${type}\r\nContent-Length: 1000000000\r\n\r\n${"x".repeat(20_000)}`);
    await expect.poll(() => answer).toContain(`HTTP/1.1 ${status}`);
    const sending = setInterval(() => { socket.write("x".repeat(200_000)); }, 5);
    await closed;
    clearInterval(sending);
    expect(socket.bytesWritten).toBeLessThan(20_000_000);
  });
  it("drops a request without a client address", async () => {
    const { identity, register } = fakeIdentity();
    const { app } = await start(identity);
    const path = join(tmpdir(), `identity-${String(process.pid)}.sock`);
    const server = createServer((app.getHttpServer() as Server).listeners("request")[0] as RequestListener).listen(path);
    try {
      await once(server, "listening");
      await expect(new Promise((done, fail) => { request({ socketPath: path, path: REGISTER, method: "POST" }, done).on("error", fail).end("{}"); })).rejects.toMatchObject({ code: "ECONNRESET" });
      expect(register).not.toHaveBeenCalled();
    } finally { server.close(); }
  });
  it("a client that leaves while it sends is no error", async () => {
    const { identity, register } = fakeIdentity();
    const { port, events } = await start(identity);
    const socket = connect(port, "127.0.0.1");
    socket.write(`POST ${REGISTER} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{"email"`);
    await new Promise((done) => setTimeout(done, 100));
    socket.destroy();
    await new Promise((done) => setTimeout(done, 100));
    expect(events).toEqual([]);
    expect(register).not.toHaveBeenCalled();
    expect((await post(port, REGISTER, { email: EMAIL, password: PASSWORD })).status).toBe(202);
  });
});

describe("everything else under the path is denied", () => {
  it.each([["GET", REGISTER], ["GET", CONFIRM], ["GET", `${CONFIRM}?proofToken=x`], ["PUT", REGISTER], ["DELETE", REGISTER], ["PATCH", REGISTER], ["OPTIONS", REGISTER],
    ["POST", BASE], ["POST", `${BASE}/`], ["POST", `${BASE}/auth`], ["GET", `${BASE}/auth/login`], ["POST", `${BASE}/sessions`], ["POST", `${BASE}/sessions/logout-all`], ["DELETE", `${BASE}/sessions/6f1c1c1e-7a52-4d0e-9d1b-0d9a4c2f5b11`], ["GET", `${BASE}/me`], ["POST", `${REGISTER}/`], ["POST", `${REGISTER}/x`], ["POST", `${BASE}//auth/register`],
    ["POST", `${BASE}/AUTH/register`], ["POST", `${BASE}/auth/%72egister`], ["POST", `${BASE}/auth/../auth/register`], ["POST", `${BASE}/constructor`]])("%s %s", async (method, path) => {
    const { identity, register, resend, confirm } = fakeIdentity();
    const { port } = await start(identity);
    const answer = await send(port, path, { method, headers: { "content-type": "application/json" }, chunks: method === "GET" ? [] : [JSON.stringify({ email: EMAIL, password: PASSWORD })] });
    expect(answer.json).toEqual(NOT_FOUND);
    expect(answer.headers["cache-control"]).toBe("no-store");
    for (const call of [register, resend, confirm]) expect(call).not.toHaveBeenCalled();
  });
  it("HEAD too", async () => {
    const { port } = await start(fakeIdentity().identity);
    expect(await send(port, REGISTER, { method: "HEAD" })).toMatchObject({ status: 404, text: "" });
  });
  it.each(["/api/v1/%69dentity/auth/register", "//api/v1/identity/auth/register", "/api/v1/identity%2Fauth/register"])("no spelling of the path avoids the checks: %s", async (path) => {
    const { identity, register } = fakeIdentity();
    const { port } = await start(identity);
    const answer = await post(port, path, { email: EMAIL, password: PASSWORD });
    expect(answer.status).toBe(404);
    expect(register).not.toHaveBeenCalled();
  });
  it("another case of the path gets the same checks", async () => {
    const { identity, register } = fakeIdentity();
    const { port } = await start(identity);
    const path = REGISTER.replace("/api/v1/identity", "/API/V1/Identity");
    expect((await post(port, path, { email: EMAIL, password: PASSWORD, more: 1 })).json).toEqual(invalid(["body", "UNKNOWN_FIELD"]));
    expect((await send(port, path, { headers: { "content-type": "text/plain" }, chunks: ["{}"] })).status).toBe(415);
    expect(register).not.toHaveBeenCalled();
  });
});

describe("inside a Host application", () => {
  it("does nothing when the Host has answered already", async () => {
    const { identity, register } = fakeIdentity();
    const failed = vi.fn();
    const { port } = await start(identity, { before: (app) => { app.use((_: unknown, response: { end(text: string): void }, next: () => void) => { response.end("mine"); next(); }); }, after: (app) => { app.use((_: unknown, __: unknown, ___: unknown, next: () => void) => { failed(); next(); }); } });
    expect((await post(port, REGISTER, { email: "owner@example.test", password: "violet harbour lantern" })).text).toBe("mine");
    expect(failed).not.toHaveBeenCalled();
    expect(register).not.toHaveBeenCalled();
  });
  it("leaves the other routes alone, with their own body parser", async () => {
    class Product { echo(body: unknown) { return body; } }
    Controller("product")(Product);
    Post()(Product.prototype, "echo", Object.getOwnPropertyDescriptor(Product.prototype, "echo") as PropertyDescriptor);
    Body()(Product.prototype, "echo", 0);
    const { port } = await start(fakeIdentity().identity, { host: { controllers: [Product] } });
    const answer = await post(port, "/product", { a: "x".repeat(20_000) });
    expect(answer.status).toBe(201);
    expect(answer.headers["cache-control"]).toBeUndefined();
    expect((await send(port, "/api/v1/identityx", { method: "GET" })).text).toContain("Cannot GET");
  });
  it("works with a body parser that is added after it", async () => {
    const { identity, register } = fakeIdentity();
    const { port } = await start(identity, { after: addParser });
    expect((await post(port, REGISTER, { email: EMAIL, password: PASSWORD })).status).toBe(202);
    expect(register).toHaveBeenCalledOnce();
  });
  it("answers 500 when something read the body first, because the limits would not hold", async () => {
    const { identity, register } = fakeIdentity();
    const { port, events } = await start(identity, { before: addParser });
    expect((await post(port, REGISTER, { email: EMAIL, password: PASSWORD })).json).toEqual(INTERNAL);
    expect(events).toMatchObject([{ code: "INTERNAL_ERROR" }]);
    expect(register).not.toHaveBeenCalled();
  });
  it("works at another path, with a global prefix that leaves it out, and with versions", async () => {
    const { identity, register } = fakeIdentity();
    const { port } = await start(identity, { path: "/id", after: (app) => { app.setGlobalPrefix("api", { exclude: ["id/*path"] }); app.enableVersioning({ type: VersioningType.URI, defaultVersion: "1" }); } });
    expect((await post(port, "/id/auth/register", { email: EMAIL, password: PASSWORD })).status).toBe(202);
    expect(register).toHaveBeenCalledOnce();
    expect((await post(port, REGISTER, {})).status).toBe(404);
  });
  it("keeps CORS headers that were set up before it", async () => {
    const { port } = await start(fakeIdentity().identity, { before: (app) => { app.enableCors({ origin: "https://app.example.test" }); } });
    const answer = await post(port, REGISTER, {}, { origin: "https://app.example.test" });
    expect(answer).toMatchObject({ status: 400, headers: { "access-control-allow-origin": "https://app.example.test" } });
  });
  it("loads in an application context, which serves nothing", async () => {
    const { identity } = fakeIdentity();
    class Command {}
    Module({ imports: [IdentityNestModule.register({ identity, transport: transportOf("NATIVE_TOKEN"), observe: vi.fn() })] })(Command);
    const context = await NestFactory.createApplicationContext(Command, { logger: false, abortOnError: false });
    expect(context.get(IDENTITY)).toBe(identity);
    await context.close();
  });
  it("offers the facade to the product", async () => {
    const { identity } = fakeIdentity();
    let injected: unknown;
    class Service { constructor(value: IdentityModule) { injected = value; } }
    Inject(IDENTITY)(Service, undefined, 0);
    class Feature {}
    Module({ providers: [Service] })(Feature);
    await start(identity, { host: { imports: [Feature] } });
    expect(injected).toBe(identity);
  });
  it("registerAsync builds the options from other providers", async () => {
    const { identity, register } = fakeIdentity();
    class Settings {}
    Module({ providers: [{ provide: "identity", useValue: Promise.resolve(identity) }], exports: ["identity"] })(Settings);
    class Host {}
    Module({ imports: [IdentityNestModule.registerAsync({ path: "/x", imports: [Settings], inject: ["identity"], useFactory: (value: IdentityModule) => ({ identity: value, transport: transportOf("BROWSER_COOKIE"), observe: vi.fn() }) })] })(Host);
    const app = await NestFactory.create(Host, { logger: false, abortOnError: false });
    running.push(app);
    useIdentityHttp(app);
    await app.listen(0, "127.0.0.1");
    expect((await post(Number(new URL(await app.getUrl()).port), "/x/auth/register", { email: EMAIL, password: PASSWORD })).status).toBe(202);
    expect(register).toHaveBeenCalledOnce();
  });
});

describe("guards of the Host", () => {
  const guard = (error: Error): { provide: typeof APP_GUARD; useValue: CanActivate } => ({ provide: APP_GUARD, useValue: { canActivate: () => { throw error; } } });
  it.each([[new ForbiddenException(SECRET), 403, "PERMISSION_DENIED"], [new HttpException(SECRET, 429), 429, "RATE_LIMIT_EXCEEDED"], [new HttpException(SECRET, 503), 503, "IDENTITY_UNAVAILABLE"], [new UnauthorizedException(SECRET), 500, "INTERNAL_ERROR"]])(
    "%s", async (error, status, code) => {
      const { identity, register } = fakeIdentity();
      const { port, events } = await start(identity, { host: { providers: [guard(error)] } });
      const answer = await post(port, REGISTER, { email: EMAIL, password: PASSWORD });
      expect(answer.json).toMatchObject({ status, code });
      expect(answer.text + JSON.stringify(events)).not.toContain(SECRET);
      expect(events).toHaveLength(status >= 500 ? 1 : 0);
      expect(register).not.toHaveBeenCalled();
    });
  it("a route of this module without a declaration would be refused", async () => {
    const { identity, register } = fakeIdentity();
    const handler = Object.getOwnPropertyDescriptor(RegistrationController.prototype, "register")?.value as object;
    Reflect.deleteMetadata(Public.KEY, handler);
    try {
      const { port } = await start(identity);
      expect((await post(port, REGISTER, { email: EMAIL, password: PASSWORD })).json).toMatchObject({ status: 403, code: "PERMISSION_DENIED" });
      expect(register).not.toHaveBeenCalled();
    } finally {
      Reflect.defineMetadata(Public.KEY, true, handler);
    }
  });
  it("AccessGuard for the whole application refuses a route without a declaration", async () => {
    class Product { open() { return "open"; } forgotten() { return "never"; } }
    Controller("product")(Product);
    for (const name of ["open", "forgotten"] as const) Get(name)(Product.prototype, name, Object.getOwnPropertyDescriptor(Product.prototype, name) as PropertyDescriptor);
    Public()(Product.prototype, "open", Object.getOwnPropertyDescriptor(Product.prototype, "open") as PropertyDescriptor);
    const { port } = await start(fakeIdentity().identity, { host: { controllers: [Product], providers: [{ provide: APP_GUARD, useClass: AccessGuard }] } });
    expect(await send(port, "/product/open", { method: "GET" })).toMatchObject({ status: 200, text: "open" });
    class Open { any() { return "open"; } }
    Controller("open")(Open);
    Public()(Open);
    Get()(Open.prototype, "any", Object.getOwnPropertyDescriptor(Open.prototype, "any") as PropertyDescriptor);
    const second = await start(fakeIdentity().identity, { host: { controllers: [Open], providers: [{ provide: APP_GUARD, useClass: AccessGuard }] } });
    expect((await send(second.port, "/open", { method: "GET" })).status).toBe(200);
    expect((await send(port, "/product/forgotten", { method: "GET" })).status).toBe(403);
    expect((await post(port, REGISTER, { email: EMAIL, password: PASSWORD })).status).toBe(202);
  });
});

it("no controller runs for a request that avoided the checks", () => {
  expect(() => contextOf(new IncomingMessage(new Socket()))).toThrow("did not pass useIdentityHttp");
});

describe("startup refuses", () => {
  it("an application without useIdentityHttp", async () => {
    await expect(start(fakeIdentity().identity, { install: false })).rejects.toThrow("call useIdentityHttp(app)");
  });
  it("useIdentityHttp twice", async () => {
    await expect(start(fakeIdentity().identity, { after: useIdentityHttp })).rejects.toThrow("already called");
  });
  it("a global prefix that moves the routes away from the checks", async () => {
    await expect(start(fakeIdentity().identity, { after: (app) => { app.setGlobalPrefix("api"); } })).rejects.toThrow("not served at /api/v1/identity");
  });
  it.each(["", "/", "api", "/api/", "/a b", "/:id", "/a/*rest", "/a//b", "/a\n"])("the path %j", async (path) => {
    await expect(start(fakeIdentity().identity, { path })).rejects.toThrow("identity path");
  });
  it("proxies that cannot be trusted", async () => {
    await expect(start(fakeIdentity({ trustedProxies: ["0.0.0.0/0"] }).identity)).rejects.toMatchObject({ name: "IdentityConfigurationError", problems: [{ path: "trustedProxies", reason: "INVALID" }] });
  });
});
