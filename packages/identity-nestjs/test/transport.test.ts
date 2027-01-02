// SEC-004 and API-002: how each profile hands over credentials, and what it refuses. Core is replaced.
import type { IncomingMessage, ServerResponse } from "node:http";
import { Controller, Get, Post, RequestMapping, RequestMethod, Res, Sse, type ExecutionContext, type INestApplication, type Type } from "@nestjs/common";
import { APP_GUARD, ModuleRef, Reflector } from "@nestjs/core";
import { IdentityUnavailableError, type IdentityModule, type UnavailableReason } from "@kernovale/identity-core";
import { EMPTY, from, of, throwError, concat as joined } from "rxjs";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AccessGuard, Authenticated, CurrentPrincipal, IdentityNestModule, MeaningfulActivity, principalOf, Public, setBffCookie, type IdentityTransport, type TransportProfile } from "../src/index.js";
import { BASE, BEARER, closeAll, cookiesOf, CREDENTIALS, CURRENT, FakeBff, fakeIdentity, FROM_PAGE, LOGIN, LOGOUT, NEXT, PAGE, post, PRINCIPAL, REFRESH, REGISTER, send, SESSIONS, start, SUMMARY, transportOf, type Answer } from "./support.js";

afterEach(closeAll);
const ACCOUNT = { email: "owner@example.test", password: "violet harbour lantern" };
const CONTEXT = { ipAddress: "127.0.0.1", traceId: expect.any(String) as unknown };
const [REFRESH_COOKIE, DEVICE_COOKIE, BFF_COOKIE] = ["__Host-identity_refresh", "__Host-identity_device", "__Host-identity_bff"];
const ATTRIBUTES = (seconds: number) => `; Path=/; Max-Age=${String(seconds)}; Secure; HttpOnly; SameSite=Strict`;
const CLEARED = `${REFRESH_COOKIE}=${ATTRIBUTES(0)}`;
const signedIn = `other=1; ${REFRESH_COOKIE}=${CREDENTIALS.refreshToken}; ${DEVICE_COOKIE}=${CREDENTIALS.deviceToken}`;
const code = ({ status, json }: Answer) => [status, json["code"]];
const secrets = [CREDENTIALS.accessToken, CREDENTIALS.refreshToken, CREDENTIALS.deviceToken, NEXT.accessToken, NEXT.refreshToken];
const shown = ({ text }: Answer) => secrets.filter((secret) => text.includes(secret));
const open = async (profile: TransportProfile, more: Parameters<typeof start>[1] = {}) => {
  const fake = fakeIdentity();
  const bff = new FakeBff();
  return { ...fake, bff, ...await start(fake.identity, { transport: transportOf(profile, bff), ...more }) };
};
const empty = (port: number, path: string, headers: Record<string, string> = {}) => send(port, path, { headers });
const get = (port: number, path: string, headers: Record<string, string> = {}) => send(port, path, { method: "GET", headers });
/** Signs in and returns the cookie of the Host. */
const bffLogin = async (port: number) => cookiesOf(await post(port, LOGIN, ACCOUNT, FROM_PAGE)).find((cookie) => cookie.startsWith(BFF_COOKIE)) ?? "";

describe("login", () => {
  it("BROWSER_COOKIE: the access token in the body, everything else in cookies that no script can read", async () => {
    const { port, login, sessions } = await open("BROWSER_COOKIE");
    const answer = await post(port, LOGIN, { ...ACCOUNT, deviceName: "Laptop" }, FROM_PAGE);
    expect(answer.status).toBe(200);
    expect(answer.json).toEqual({ kind: "AUTHENTICATED", session: { transport: "BROWSER_COOKIE", accessToken: CREDENTIALS.accessToken, expiresIn: 300 } });
    expect(answer.headers["set-cookie"]).toEqual([`${REFRESH_COOKIE}=${CREDENTIALS.refreshToken}${ATTRIBUTES(86_400)}`, `${DEVICE_COOKIE}=${CREDENTIALS.deviceToken}${ATTRIBUTES(7_776_000)}`]);
    expect(answer.headers["cache-control"]).toBe("no-store");
    expect(login.mock.calls).toEqual([[{ ...ACCOUNT, deviceName: "Laptop" }, CONTEXT]]);
    expect(sessions.endReplaced).not.toHaveBeenCalled();
  });
  it("BROWSER_COOKIE: sends the device, and ends the session that the browser had, only after a success", async () => {
    const { port, login, sessions } = await open("BROWSER_COOKIE");
    login.mockResolvedValueOnce({ ok: false, error: { code: "AUTHENTICATION_FAILED" } });
    const refused = await post(port, LOGIN, ACCOUNT, { ...FROM_PAGE, cookie: signedIn });
    expect(code(refused)).toEqual([400, "AUTHENTICATION_FAILED"]);
    expect(refused.headers["set-cookie"]).toBeUndefined();
    expect(sessions.endReplaced).not.toHaveBeenCalled();
    await post(port, LOGIN, ACCOUNT, { ...FROM_PAGE, cookie: signedIn });
    expect(login.mock.lastCall?.[0]).toEqual({ ...ACCOUNT, deviceToken: CREDENTIALS.deviceToken });
    expect(sessions.endReplaced.mock.calls).toEqual([[{ refreshToken: CREDENTIALS.refreshToken }, CONTEXT]]);
  });
  it("NATIVE_TOKEN: everything in the body, and cookies mean nothing", async () => {
    const { port, login, sessions } = await open("NATIVE_TOKEN");
    const answer = await post(port, LOGIN, { ...ACCOUNT, deviceToken: "mine" }, { cookie: signedIn });
    expect(answer.json).toEqual({ kind: "AUTHENTICATED", session: { transport: "NATIVE_TOKEN", accessToken: CREDENTIALS.accessToken, refreshToken: CREDENTIALS.refreshToken, deviceToken: CREDENTIALS.deviceToken, expiresIn: 300 } });
    expect(answer.headers["set-cookie"]).toBeUndefined();
    expect(login.mock.calls[0]?.[0]).toEqual({ ...ACCOUNT, deviceToken: "mine" });
    await post(port, LOGIN, ACCOUNT, { cookie: signedIn });
    expect(login.mock.lastCall?.[0]).toEqual(ACCOUNT);
    expect(sessions.endReplaced).not.toHaveBeenCalled();
  });
  it("WEB_BFF: no token at all, only the cookie of the Host and the one of the device", async () => {
    const { port, bff, login } = await open("WEB_BFF");
    const answer = await post(port, LOGIN, ACCOUNT, { ...FROM_PAGE, cookie: signedIn });
    expect(answer.json).toEqual({ kind: "AUTHENTICATED", session: { transport: "WEB_BFF" } });
    expect(answer.headers["set-cookie"]).toEqual([`${BFF_COOKIE}=secret-1${ATTRIBUTES(86_400)}`, `${DEVICE_COOKIE}=${CREDENTIALS.deviceToken}${ATTRIBUTES(7_776_000)}`]);
    expect(shown(answer)).toEqual([]);
    expect(login.mock.calls[0]?.[0]).toMatchObject({ deviceToken: CREDENTIALS.deviceToken });
    expect([...bff.stored.values()]).toEqual([{ accessToken: CREDENTIALS.accessToken, refreshToken: CREDENTIALS.refreshToken }]);
  });
  it("WEB_BFF: ends the session before, after the new one is stored, and keeps the new cookie", async () => {
    const { port, bff, sessions } = await open("WEB_BFF");
    const cookie = await bffLogin(port);
    sessions.endReplaced.mockImplementation(() => { expect(bff.stored.size).toBe(2); return Promise.resolve(); });
    const answer = await post(port, LOGIN, ACCOUNT, { ...FROM_PAGE, cookie });
    expect(sessions.endReplaced).toHaveBeenCalledExactlyOnceWith({ refreshToken: CREDENTIALS.refreshToken }, CONTEXT);
    expect([...bff.stored.keys()]).toEqual(["secret-2"]);
    expect(cookiesOf(answer)).toContain(`${BFF_COOKIE}=secret-2`);
  });
  it("WEB_BFF: when the Host cannot store the session, it ends, and the answer is 503 without a cookie", async () => {
    const { port, bff, sessions, events } = await open("WEB_BFF", { before: (app) => { app.use((_: unknown, response: { setHeader(name: string, value: string[]): void }, next: () => void) => { response.setHeader("Set-Cookie", ["product=1"]); next(); }); } });
    const store = bff.store;
    bff.store = async (response, credentials) => { await store(response, credentials); throw Object.assign(new TypeError(CREDENTIALS.refreshToken), { code: "ECONNREFUSED" }); };
    const answer = await post(port, LOGIN, ACCOUNT, { ...FROM_PAGE, cookie: signedIn });
    expect(code(answer)).toEqual([503, "IDENTITY_UNAVAILABLE"]);
    expect(answer.headers["set-cookie"]).toEqual(["product=1"]);
    expect(sessions.endUndelivered.mock.calls).toEqual([[{ refreshToken: CREDENTIALS.refreshToken }, CONTEXT]]);
    expect(sessions.endReplaced).not.toHaveBeenCalled();
    expect(events).toMatchObject([{ code: "IDENTITY_UNAVAILABLE", reason: "HOST", error: "TypeError", errorCode: "ECONNREFUSED" }]);
    expect(JSON.stringify(events)).not.toContain(CREDENTIALS.refreshToken);
  });
  it("WEB_BFF: removes the cookie of a failed store, however the Host set it", async () => {
    for (const earlier of [false, true]) {
      const { port, bff } = await open("WEB_BFF", { before: (app) => { app.use((_: unknown, response: ServerResponse, next: () => void) => { if (earlier) response.setHeader("Set-Cookie", ["product=1"]); next(); }); } });
      bff.store = (response) => { response.appendHeader("Set-Cookie", "__Host-identity_bff=x"); return Promise.reject(new Error("x")); };
      const answer = await post(port, LOGIN, ACCOUNT, FROM_PAGE);
      expect([answer.status, answer.headers["set-cookie"]]).toEqual([503, earlier ? ["product=1"] : undefined]);
    }
  });
  it("WEB_BFF: refuses a secret that would change the cookie", async () => {
    const { port, bff, sessions } = await open("WEB_BFF");
    bff.store = (response) => { setBffCookie(response, "x; Domain=example.test", 60); return Promise.resolve(); };
    const answer = await post(port, LOGIN, ACCOUNT, FROM_PAGE);
    expect([answer.status, answer.headers["set-cookie"]]).toEqual([503, undefined]);
    expect(sessions.endUndelivered).toHaveBeenCalledOnce();
  });
  it("BROWSER_COOKIE: answers only when the session before has ended", async () => {
    const { port, sessions } = await open("BROWSER_COOKIE");
    let ended = false;
    sessions.endReplaced.mockImplementation(() => new Promise((done) => { setTimeout(() => { ended = true; done(); }, 100); }));
    await post(port, LOGIN, ACCOUNT, { ...FROM_PAGE, cookie: signedIn });
    expect(ended).toBe(true);
  });
  it("WEB_BFF: a failure to end the old session is only reported", async () => {
    const { port, bff, events } = await open("WEB_BFF");
    bff.forget = () => Promise.reject(new Error("x"));
    expect((await post(port, LOGIN, ACCOUNT, FROM_PAGE)).status).toBe(200);
    expect(events).toMatchObject([{ code: "SESSION_NOT_REPLACED", error: "Error" }]);
  });
  it.each(["WEB_BFF", "BROWSER_COOKIE"] as const)("%s refuses the field of native clients", async (profile) => {
    const { port, login } = await open(profile);
    expect((await post(port, LOGIN, { ...ACCOUNT, deviceToken: "x" }, FROM_PAGE)).json["errors"]).toEqual([{ field: "body", reason: "UNKNOWN_FIELD" }]);
    expect(login).not.toHaveBeenCalled();
  });
  it("keeps the cookies that the product sets, and refuses a challenge that nobody could complete", async () => {
    const { port, login, events } = await open("BROWSER_COOKIE", { before: (app) => { app.use((_: unknown, response: { setHeader(name: string, value: string): void }, next: () => void) => { response.setHeader("Set-Cookie", "product=1"); next(); }); } });
    expect(cookiesOf(await post(port, LOGIN, ACCOUNT, FROM_PAGE))).toEqual(["product=1", `${REFRESH_COOKIE}=${CREDENTIALS.refreshToken}`, `${DEVICE_COOKIE}=${CREDENTIALS.deviceToken}`]);
    login.mockResolvedValue({ ok: true, value: { kind: "CHALLENGE_REQUIRED", challenge: { type: "MFA_TOTP", challengeToken: "challenge-token", expiresInSeconds: 60 } } });
    const answer = await post(port, LOGIN, ACCOUNT, FROM_PAGE);
    expect(code(answer)).toEqual([500, "INTERNAL_ERROR"]);
    expect(answer.text + JSON.stringify(events)).not.toContain("challenge-token");
  });
});

describe("refresh", () => {
  it("BROWSER_COOKIE: takes the cookie and replaces it, until the absolute deadline and no longer", async () => {
    const { port, sessions } = await open("BROWSER_COOKIE");
    for (const answer of [await empty(port, REFRESH, { ...FROM_PAGE, cookie: signedIn }), await post(port, REFRESH, {}, { ...FROM_PAGE, cookie: signedIn })]) {
      expect(answer.status).toBe(200);
      expect(answer.json).toEqual({ transport: "BROWSER_COOKIE", accessToken: NEXT.accessToken, expiresIn: 299 });
      expect(answer.headers["set-cookie"]).toEqual([`${REFRESH_COOKIE}=${NEXT.refreshToken}${ATTRIBUTES(80_000)}`]);
    }
    expect(sessions.refresh.mock.calls[0]).toEqual([{ refreshToken: CREDENTIALS.refreshToken }, CONTEXT]);
  });
  it("BROWSER_COOKIE: an invalid token clears the cookie, nothing else does", async () => {
    const { port, sessions } = await open("BROWSER_COOKIE");
    const call = () => empty(port, REFRESH, { ...FROM_PAGE, cookie: signedIn });
    sessions.refresh.mockResolvedValueOnce({ ok: false, error: { code: "SESSION_INVALID" } });
    const invalid = await call();
    expect([...code(invalid), invalid.headers["www-authenticate"], invalid.headers["set-cookie"]]).toEqual([401, "SESSION_INVALID", "Bearer", [CLEARED]]);
    sessions.refresh.mockResolvedValueOnce({ ok: false, error: { code: "RATE_LIMIT_EXCEEDED", retryAfterSeconds: 7 } });
    sessions.refresh.mockRejectedValueOnce(new IdentityUnavailableError("DATABASE_UNAVAILABLE"));
    sessions.refresh.mockRejectedValueOnce(new Error("x"));
    for (const status of [429, 503, 500]) {
      const answer = await call();
      expect([answer.status, answer.headers["set-cookie"]]).toEqual([status, undefined]);
    }
  });
  it("BROWSER_COOKIE: a visitor without a cookie is refused without asking Core", async () => {
    const { port, sessions } = await open("BROWSER_COOKIE");
    for (const cookie of ["", `${REFRESH_COOKIE}=`, `identity_refresh=${CREDENTIALS.refreshToken}`, `x${REFRESH_COOKIE}=1`]) expect(code(await empty(port, REFRESH, { ...FROM_PAGE, cookie }))).toEqual([401, "SESSION_INVALID"]);
    expect(sessions.refresh).not.toHaveBeenCalled();
  });
  it("BROWSER_COOKIE: refuses a token in the body", async () => {
    const { port, sessions } = await open("BROWSER_COOKIE");
    for (const path of [REFRESH, LOGOUT]) expect((await post(port, path, { refreshToken: "x" }, { ...FROM_PAGE, cookie: signedIn })).json["errors"]).toEqual([{ field: "body", reason: "UNKNOWN_FIELD" }]);
    expect([sessions.refresh, sessions.logout].map((call) => call.mock.calls)).toEqual([[], []]);
  });
  it("NATIVE_TOKEN: takes the body and never the cookie", async () => {
    const { port, sessions } = await open("NATIVE_TOKEN");
    const answer = await post(port, REFRESH, { refreshToken: "mine" }, { cookie: signedIn });
    expect(answer.json).toEqual({ transport: "NATIVE_TOKEN", accessToken: NEXT.accessToken, refreshToken: NEXT.refreshToken, expiresIn: 299 });
    expect(answer.headers["set-cookie"]).toBeUndefined();
    expect(sessions.refresh.mock.calls).toEqual([[{ refreshToken: "mine" }, CONTEXT]]);
    expect((await post(port, REFRESH, {}, { cookie: signedIn })).json["errors"]).toEqual([{ field: "refreshToken", reason: "REQUIRED" }]);
    expect((await empty(port, REFRESH, { cookie: signedIn })).status).toBe(415);
    sessions.refresh.mockResolvedValueOnce({ ok: false, error: { code: "SESSION_INVALID" } });
    expect((await post(port, REFRESH, { refreshToken: "mine" })).headers["set-cookie"]).toBeUndefined();
  });
  it("WEB_BFF: has no such route", async () => {
    const { port, sessions } = await open("WEB_BFF");
    expect(code(await empty(port, REFRESH, { ...FROM_PAGE, cookie: signedIn }))).toEqual([404, "RESOURCE_NOT_FOUND"]);
    expect(sessions.refresh).not.toHaveBeenCalled();
  });
  it.each<[UnavailableReason, boolean]>([["DATABASE_UNAVAILABLE", true], ["KEY_UNAVAILABLE", true], ["CONTENTION", true], ["OUTCOME_UNKNOWN", false]])("a 503 for %s says retrySafe: %s", async (reason, retrySafe) => {
    const { port, sessions } = await open("NATIVE_TOKEN");
    sessions.refresh.mockRejectedValue(new IdentityUnavailableError(reason));
    expect((await post(port, REFRESH, { refreshToken: "x" })).json).toMatchObject({ status: 503, retrySafe });
    sessions.logout.mockRejectedValue(new IdentityUnavailableError(reason));
    expect((await post(port, LOGOUT, { refreshToken: "x" })).json).not.toHaveProperty("retrySafe");
  });
  it("a 503 that does not come from the refresh itself is never safe to repeat", async () => {
    const guard = { provide: APP_GUARD, useValue: { canActivate: () => { throw new IdentityUnavailableError("DATABASE_UNAVAILABLE"); } } };
    const { port } = await open("NATIVE_TOKEN", { host: { providers: [guard] } });
    expect((await post(port, REFRESH, { refreshToken: "x" })).json).toMatchObject({ status: 503, retrySafe: false });
  });
});

describe("logout", () => {
  it("BROWSER_COOKIE: gives Core both credentials and clears the refresh cookie, never the device", async () => {
    const { port, sessions } = await open("BROWSER_COOKIE");
    const answer = await empty(port, LOGOUT, { ...FROM_PAGE, ...BEARER, cookie: signedIn });
    expect(answer).toMatchObject({ status: 204, text: "", headers: { "set-cookie": [CLEARED], "cache-control": "no-store" } });
    expect(sessions.logout.mock.calls).toEqual([[{ accessToken: CREDENTIALS.accessToken, refreshToken: CREDENTIALS.refreshToken }, CONTEXT]]);
  });
  it("BROWSER_COOKIE: nothing at all is signed out already, a useless token is not", async () => {
    const { port, sessions } = await open("BROWSER_COOKIE");
    expect(await empty(port, LOGOUT, FROM_PAGE)).toMatchObject({ status: 204, headers: { "set-cookie": [CLEARED] } });
    expect(sessions.logout).not.toHaveBeenCalled();
    for (const error of ["ACCESS_TOKEN_EXPIRED", "SESSION_INVALID"] as const) {
      sessions.logout.mockResolvedValueOnce({ ok: false, error: { code: error } });
      const answer = await empty(port, LOGOUT, { ...FROM_PAGE, authorization: "Basic x" });
      expect([...code(answer), answer.headers["www-authenticate"], answer.headers["set-cookie"]]).toEqual([401, error, "Bearer", undefined]);
    }
    expect(sessions.logout.mock.lastCall?.[0]).toEqual({ accessToken: "" });
  });
  it("BROWSER_COOKIE: an outage keeps the cookie", async () => {
    const { port, sessions } = await open("BROWSER_COOKIE");
    sessions.logout.mockRejectedValue(new IdentityUnavailableError("DATABASE_UNAVAILABLE"));
    expect(await empty(port, LOGOUT, { ...FROM_PAGE, cookie: signedIn })).toMatchObject({ status: 503, json: { code: "IDENTITY_UNAVAILABLE" } });
    expect((await empty(port, LOGOUT, { ...FROM_PAGE, cookie: signedIn })).headers["set-cookie"]).toBeUndefined();
  });
  it("NATIVE_TOKEN: header, body or both, and never a cookie", async () => {
    const { port, sessions } = await open("NATIVE_TOKEN");
    expect((await post(port, LOGOUT, { refreshToken: "mine" }, { ...BEARER, cookie: signedIn })).headers["set-cookie"]).toBeUndefined();
    await empty(port, LOGOUT, { ...BEARER, cookie: signedIn });
    await empty(port, LOGOUT, { cookie: signedIn });
    expect(sessions.logout.mock.calls.map(([given]) => given)).toEqual([{ accessToken: CREDENTIALS.accessToken, refreshToken: "mine" }, { accessToken: CREDENTIALS.accessToken }, {}]);
  });
  it("WEB_BFF: ends the stored session first, then forgets it, then clears the cookie", async () => {
    const { port, bff, sessions } = await open("WEB_BFF");
    const cookie = await bffLogin(port);
    sessions.logout.mockRejectedValueOnce(new IdentityUnavailableError("DATABASE_UNAVAILABLE"));
    const failed = await empty(port, LOGOUT, { ...FROM_PAGE, cookie });
    expect([failed.status, failed.headers["set-cookie"], bff.stored.size]).toEqual([503, undefined, 1]);
    const answer = await empty(port, LOGOUT, { ...FROM_PAGE, cookie });
    expect(answer).toMatchObject({ status: 204, headers: { "set-cookie": [`${BFF_COOKIE}=${ATTRIBUTES(0)}`] } });
    expect(sessions.logout.mock.lastCall).toEqual([{ refreshToken: CREDENTIALS.refreshToken }, CONTEXT]);
    expect(bff.stored.size).toBe(0);
    expect((await empty(port, LOGOUT, { ...FROM_PAGE, cookie })).status).toBe(204);
  });
  it("WEB_BFF: succeeds when the Host tried again and the session has ended", async () => {
    const { port, bff, sessions } = await open("WEB_BFF");
    sessions.logout.mockRejectedValueOnce(new IdentityUnavailableError("CONTENTION"));
    bff.forget = async (_, revoke) => { await revoke("x").catch(() => revoke("x")); };
    expect((await empty(port, LOGOUT, FROM_PAGE)).status).toBe(204);
    expect(sessions.logout).toHaveBeenCalledTimes(2);
  });
  it("WEB_BFF: no success when the Host hides that the session still lives, or fails itself", async () => {
    const { port, bff, sessions } = await open("WEB_BFF");
    sessions.logout.mockRejectedValue(new IdentityUnavailableError("KEY_UNAVAILABLE"));
    bff.forget = async (_, revoke) => { await revoke("x").catch(() => undefined); };
    expect((await empty(port, LOGOUT, FROM_PAGE)).status).toBe(503);
    bff.forget = () => Promise.reject(new Error("x"));
    expect(await empty(port, LOGOUT, FROM_PAGE)).toMatchObject({ status: 503, json: { code: "IDENTITY_UNAVAILABLE" } });
  });
});

describe("the session routes", () => {
  const view = { ...SUMMARY, createdAt: "2027-01-01T12:00:00.000Z", lastActivityAt: "2027-01-01T12:00:00.000Z", idleExpiresAt: "2027-01-01T12:00:00.000Z", absoluteExpiresAt: "2027-01-01T12:00:00.000Z" };
  it.each(["BROWSER_COOKIE", "NATIVE_TOKEN"] as const)("%s: need a bearer token, and a cookie is none", async (profile) => {
    const { port, sessions } = await open(profile);
    expect(await get(port, CURRENT, BEARER)).toMatchObject({ status: 200, json: view, headers: { "cache-control": "no-store" } });
    expect((await get(port, SESSIONS, { authorization: `bearer  ${CREDENTIALS.accessToken}` })).json).toEqual({ items: [view], nextCursor: null, hasMore: false });
    expect(sessions.current.mock.calls[0]?.[0]).toBe(PRINCIPAL);
    for (const headers of [{}, { cookie: signedIn }, { authorization: CREDENTIALS.accessToken }, { authorization: `Basic ${CREDENTIALS.accessToken}` }, { authorization: `${BEARER.authorization} x` }, { "x-identity-profile": "WEB_BFF" }]) {
      for (const path of [CURRENT, SESSIONS]) {
        const answer = await get(port, path, headers);
        expect([...code(answer), answer.headers["www-authenticate"], answer.headers["content-type"]]).toEqual([401, "SESSION_INVALID", "Bearer", "application/problem+json"]);
      }
    }
    sessions.authenticate.mockResolvedValueOnce({ ok: false, error: { code: "ACCESS_TOKEN_EXPIRED" } });
    expect(code(await get(port, CURRENT, BEARER))).toEqual([401, "ACCESS_TOKEN_EXPIRED"]);
    expect(sessions.recordActivity).not.toHaveBeenCalled();
  });
  it("WEB_BFF: need the cookie of the Host, and a bearer token is none", async () => {
    const { port, bff, sessions } = await open("WEB_BFF");
    const cookie = await bffLogin(port);
    expect((await get(port, CURRENT, { cookie })).status).toBe(200);
    expect(bff.contexts).toEqual([CONTEXT]);
    for (const headers of [BEARER, { cookie: `${BFF_COOKIE}=wrong` }, {}]) expect(code(await get(port, CURRENT, headers))).toEqual([401, "SESSION_INVALID"]);
    // This browser cannot refresh.
    sessions.authenticate.mockResolvedValueOnce({ ok: false, error: { code: "ACCESS_TOKEN_EXPIRED" } });
    expect(code(await get(port, CURRENT, { cookie }))).toEqual([401, "SESSION_INVALID"]);
    bff.accessToken = () => Promise.reject(new IdentityUnavailableError("DATABASE_UNAVAILABLE"));
    expect(code(await get(port, CURRENT, { cookie }))).toEqual([503, "IDENTITY_UNAVAILABLE"]);
  });
  it("never give a body to a parser of the Host", async () => {
    const { port } = await open("NATIVE_TOKEN", { after: (app) => { (app as INestApplication & { useBodyParser(type: string): void }).useBodyParser("json"); } });
    for (const body of ["{hunter2", "x".repeat(200_000)]) for (const framing of [{ "content-length": String(body.length) }, { "transfer-encoding": "chunked" }] as Record<string, string>[]) for (const path of [CURRENT, SESSIONS]) {
      const request = { method: "GET", chunks: [body] };
      expect(code(await send(port, path, { ...request, headers: { ...framing, "content-type": "application/json" } }))).toEqual([401, "SESSION_INVALID"]);
      expect((await send(port, path, { ...request, headers: { ...framing, ...BEARER, "content-type": "application/json; charset=x" } })).status).toBe(200);
    }
  });
  it("answer although something of the Host read the body before", async () => {
    const { port } = await open("NATIVE_TOKEN", { before: (app) => {
      (app as INestApplication & { useBodyParser(type: string, options: object): void }).useBodyParser("urlencoded", { extended: false });
      app.use((_: unknown, __: unknown, next: () => void) => { setTimeout(next, 5); });
    } });
    const headers = { ...BEARER, "content-type": "application/x-www-form-urlencoded", "content-length": "3" };
    expect((await send(port, CURRENT, { method: "GET", headers, chunks: ["a=1"] })).status).toBe(200);
  });
  it("end the connection for a body without an end", async () => {
    const { port, sessions, events } = await open("NATIVE_TOKEN");
    await expect(send(port, CURRENT, { method: "GET", headers: { ...BEARER, "transfer-encoding": "chunked" }, chunks: ["x".repeat(3_000_000)] })).rejects.toThrow();
    expect([sessions.authenticate.mock.calls, events]).toEqual([[], []]);
  });
  it("pass on the page, and refuse one that is no plain value", async () => {
    const { port, sessions } = await open("NATIVE_TOKEN");
    sessions.list.mockResolvedValue({ ok: true, value: { items: [], nextCursor: "next" } });
    expect((await get(port, `${SESSIONS}?limit=5&cursor=a.b&other=1`, BEARER)).json).toEqual({ items: [], nextCursor: "next", hasMore: true });
    for (const query of ["", "?limit=", "?limit=1e1", "?limit=5&limit=6", "?cursor=", "?cursor=a&cursor=b"]) await get(port, SESSIONS + query, BEARER);
    expect(sessions.list.mock.calls.map(([, page]) => page)).toEqual([{ limit: 5, cursor: "a.b" }, {}, { limit: NaN }, { limit: NaN }, { limit: NaN }, { cursor: "" }, { cursor: "" }]);
    sessions.list.mockResolvedValue({ ok: false, error: { code: "VALIDATION_FAILED", issues: [{ field: "limit", reason: "MALFORMED" }] } });
    expect((await get(port, `${SESSIONS}?limit=0`, BEARER)).json).toMatchObject({ status: 400, errors: [{ field: "limit", reason: "MALFORMED" }] });
  });
  it("an outage is 503 and never 401", async () => {
    const { port, sessions } = await open("NATIVE_TOKEN");
    sessions.authenticate.mockRejectedValue(new IdentityUnavailableError("DATABASE_UNAVAILABLE"));
    const answer = await get(port, CURRENT, BEARER);
    expect([...code(answer), answer.headers["www-authenticate"]]).toEqual([503, "IDENTITY_UNAVAILABLE", undefined]);
  });
});

describe("CSRF", () => {
  const wrong: [string, Record<string, string>][] = [
    ["nothing", {}], ["no origin", { "x-identity-csrf": "1" }], ["no header", { origin: PAGE }], ["another value", { origin: PAGE, "x-identity-csrf": "true" }], ["two values", { origin: PAGE, "x-identity-csrf": "1, 1" }],
    ...["null", "", "http://app.example.test", "https://app.example.test:8443", "https://app.example.test/", "https://APP.example.test", "https://app.example.test.evil.test", "https://xapp.example.test", "https://example.test", `${PAGE}, https://evil.test`]
      .map((origin): [string, Record<string, string>] => [`the origin "${origin}"`, { origin, "x-identity-csrf": "1" }]),
  ];
  const paths = { BROWSER_COOKIE: [[LOGIN, "LOGIN"], [REFRESH, "REFRESH"], [LOGOUT, "LOGOUT"]], WEB_BFF: [[LOGIN, "LOGIN"], [LOGOUT, "LOGOUT"]] } as const;
  describe.each(["BROWSER_COOKIE", "WEB_BFF"] as const)("%s", (profile) => {
    it.each(wrong)("refuses %s, whatever the body is, and counts it", async (_, headers) => {
      const { port, login, sessions, bff, countCsrfRejection } = await open(profile);
      const forget = vi.spyOn(bff, "forget");
      for (const [path, operation] of paths[profile]) {
        for (const answer of [await post(port, path, ACCOUNT, { ...headers, cookie: signedIn }), await send(port, path, { headers: { ...headers, "content-type": "text/plain" }, chunks: ["x=y"] })]) {
          expect(code(answer)).toEqual([403, "CSRF_REJECTED"]);
          expect(answer.headers["set-cookie"]).toBeUndefined();
        }
        expect(countCsrfRejection.mock.calls.splice(0)).toEqual([[operation], [operation]]);
      }
      for (const call of [login, sessions.refresh, sessions.logout, forget]) expect(call).not.toHaveBeenCalled();
    });
    it("does not ask for it where no cookie is used, as in M2", async () => {
      const { port, countCsrfRejection } = await open(profile);
      expect((await post(port, REGISTER, ACCOUNT)).status).toBe(202);
      expect((await get(port, CURRENT, { origin: "https://evil.test" })).status).toBe(401);
      expect(countCsrfRejection).not.toHaveBeenCalled();
    });
  });
  it("does not depend on a wrong CORS setup of the Host", async () => {
    const { port, login } = await open("BROWSER_COOKIE", { before: (app) => { app.enableCors({ origin: true, credentials: true }); } });
    expect(code(await post(port, LOGIN, ACCOUNT, { origin: "https://evil.test", "x-identity-csrf": "1" }))).toEqual([403, "CSRF_REJECTED"]);
    expect(login).not.toHaveBeenCalled();
  });
  it("NATIVE_TOKEN refuses every request of a browser, on every route", async () => {
    const { port, login, register, sessions, countCsrfRejection } = await open("NATIVE_TOKEN");
    for (const origin of [PAGE, "null", ""]) {
      for (const path of [LOGIN, REGISTER, REFRESH, LOGOUT]) expect(code(await post(port, path, ACCOUNT, { ...FROM_PAGE, origin }))).toEqual([403, "CSRF_REJECTED"]);
      for (const path of [CURRENT, SESSIONS]) expect(code(await get(port, path, { ...BEARER, origin }))).toEqual([403, "CSRF_REJECTED"]);
    }
    expect(countCsrfRejection.mock.calls).toEqual(Array(18).fill(["NATIVE"]));
    for (const call of [login, register, sessions.refresh, sessions.logout, sessions.authenticate]) expect(call).not.toHaveBeenCalled();
  });
});

type Handler = (...values: never[]) => unknown;
/** A controller of the product, built without the syntax that this runner cannot read. */
function controller(path: string, handlers: Record<string, [MethodDecorator[], Handler]>, onClass: ClassDecorator[] = []): Type {
  class Product {}
  Controller(path)(Product);
  for (const decorate of onClass) decorate(Product);
  for (const [name, [decorators, handler]] of Object.entries(handlers)) {
    Object.defineProperty(Product.prototype, name, { value: (...values: never[]) => handler(...values), configurable: true, writable: true });
    CurrentPrincipal()(Product.prototype, name, 0);
    for (const decorate of decorators) decorate(Product.prototype, name, Object.getOwnPropertyDescriptor(Product.prototype, name) as PropertyDescriptor);
  }
  return Product;
}
const answerPrincipal: Handler = (principal: unknown) => principal;
const guarded = (...controllers: Type[]) => ({ host: { controllers, providers: [{ provide: APP_GUARD, useClass: AccessGuard }] } });

describe("routes of the product", () => {
  it.each(["BROWSER_COOKIE", "WEB_BFF"] as const)("%s: @Authenticated() protects also when the Host forgot the guard", async (profile) => {
    const handler = vi.fn(() => "secret");
    const onMethod = controller("one", { read: [[Get(), Authenticated()], handler] });
    const onClass = controller("two", { read: [[Get()], handler], change: [[Post()], handler] }, [Authenticated()]);
    for (const type of [onMethod, onClass]) for (const name of ["read", "change"]) Reflect.deleteMetadata("__routeArguments__", type, name);
    const { port } = await open(profile, { host: { controllers: [onMethod, onClass] } });
    for (const path of ["/one", "/two"]) expect(code(await get(port, path))).toEqual([401, "SESSION_INVALID"]);
    expect((await send(port, "/two")).status).toBe(profile === "WEB_BFF" ? 403 : 401);
    expect(handler).not.toHaveBeenCalled();
    const headers: Record<string, string> = profile === "WEB_BFF" ? { cookie: await bffLogin(port) } : BEARER;
    expect((await get(port, "/one", headers)).text).toBe("secret");
  });
  it("behind a BFF, every method but GET, HEAD and OPTIONS needs the page, before the Host is asked for a token", async () => {
    const all = controller("all", { any: [[RequestMapping({ method: RequestMethod.ALL }), Authenticated()], answerPrincipal] });
    const { port, bff } = await open("WEB_BFF", guarded(all));
    const cookie = await bffLogin(port);
    for (const method of ["POST", "PUT", "PATCH", "DELETE", "PROPFIND", "TRACE"]) {
      expect([method, (await send(port, "/all", { method, headers: { cookie } })).status]).toEqual([method, 403]);
      expect(bff.contexts).toEqual([]);
      if (method !== "TRACE") expect([method, (await send(port, "/all", { method, headers: { ...FROM_PAGE, cookie } })).status < 300]).toEqual([method, true]);
      bff.contexts.length = 0;
    }
    for (const method of ["GET", "HEAD", "OPTIONS"]) expect([method, (await send(port, "/all", { method, headers: { cookie } })).status]).toEqual([method, 200]);
  });
  it("behind a BFF and a proxy, the Host gets the address of the client, and the trace ID of the answer", async () => {
    const { identity, sessions } = fakeIdentity({ trustedProxies: ["127.0.0.1"] });
    const bff = new FakeBff();
    const { port, events } = await start(identity, { transport: transportOf("WEB_BFF", bff), ...guarded(product()) });
    const cookie = await bffLogin(port);
    sessions.authenticate.mockRejectedValue(new IdentityUnavailableError("DATABASE_UNAVAILABLE"));
    const { json: { traceId } } = await get(port, "/product/mine", { cookie, "x-forwarded-for": "203.0.113.9" });
    expect(bff.contexts).toEqual([{ ipAddress: "203.0.113.9", traceId }]);
    expect(events).toMatchObject([{ traceId }]);
  });
  it("no context but HTTP passes", async () => {
    const type = controller("product", { mine: [[Get(), Authenticated()], answerPrincipal] });
    const { app } = await open("NATIVE_TOKEN", guarded(type));
    const context = { getType: () => "ws", getClass: () => type, getHandler: () => (type.prototype as Record<string, unknown>)["mine"] } as unknown as ExecutionContext;
    expect(await new AccessGuard(app.get(Reflector), app.get(ModuleRef)).canActivate(context)).toBe(false);
  });
  const product = () => controller("product", { mine: [[Get("mine"), Authenticated()], answerPrincipal], change: [[Post("change"), Authenticated()], answerPrincipal] });
  it("get the principal of a live session, and a problem that their own filter can answer", async () => {
    const { port, sessions, events } = await open("BROWSER_COOKIE", guarded(product()));
    expect((await get(port, "/product/mine", BEARER)).json).toEqual(PRINCIPAL);
    const refused = await get(port, "/product/mine");
    expect(refused.json).toEqual({ type: "urn:kernovale:identity:error:session-invalid", title: "Session invalid", status: 401, code: "SESSION_INVALID", traceId: expect.any(String) as unknown });
    expect(refused.headers).toMatchObject({ "www-authenticate": "Bearer", "cache-control": "no-store", "content-type": expect.stringContaining("application/problem+json") as unknown });
    sessions.authenticate.mockRejectedValueOnce(new IdentityUnavailableError("DATABASE_UNAVAILABLE"));
    const away = await get(port, "/product/mine", BEARER);
    expect([away.status, away.json["code"]]).toEqual([503, "IDENTITY_UNAVAILABLE"]);
    expect(events).toEqual([{ code: "IDENTITY_UNAVAILABLE", reason: "DATABASE_UNAVAILABLE", traceId: away.json["traceId"] }]);
    // A bearer token is no cookie, so a change needs no CSRF check.
    expect((await send(port, "/product/change", { headers: BEARER })).status).toBe(201);
  });
  it("behind a BFF, a change needs the page and the header, reading does not", async () => {
    const { port, bff, sessions, countCsrfRejection } = await open("WEB_BFF", guarded(product()));
    const cookie = await bffLogin(port);
    expect((await get(port, "/product/mine", { cookie })).json).toEqual(PRINCIPAL);
    expect(bff.contexts).toEqual([CONTEXT]);
    sessions.authenticate.mockClear();
    for (const headers of [{ cookie }, { cookie, origin: PAGE }, { cookie, origin: "https://other.example.test", "x-identity-csrf": "1" }]) expect(code(await send(port, "/product/change", { headers: headers }))).toEqual([403, "CSRF_REJECTED"]);
    expect(countCsrfRejection.mock.calls).toEqual([["PRODUCT"], ["PRODUCT"], ["PRODUCT"]]);
    expect(sessions.authenticate).not.toHaveBeenCalled();
    expect((await send(port, "/product/change", { headers: { cookie, ...FROM_PAGE } })).status).toBe(201);
    expect((await get(port, "/product/mine", BEARER)).status).toBe(401);
  });
  it("are read from the database once for each request, also when the guard runs twice", async () => {
    const { port, sessions } = await open("NATIVE_TOKEN", guarded());
    expect((await get(port, CURRENT, BEARER)).status).toBe(200);
    expect(sessions.authenticate).toHaveBeenCalledOnce();
    await get(port, CURRENT, BEARER);
    expect(sessions.authenticate).toHaveBeenCalledTimes(2);
  });
  it("the nearest declaration counts, and both at one place mean a session", async () => {
    const mixed = controller("mixed", { open: [[Get("open"), Public()], () => "open"], closed: [[Get("closed")], () => "closed"] }, [Authenticated()]);
    const pub = controller("pub", { closed: [[Get("closed"), Authenticated()], () => "closed"], both: [[Get("both"), Public(), Authenticated()], () => "both"] }, [Public()]);
    for (const type of [mixed, pub]) for (const name of ["open", "closed", "both"]) Reflect.deleteMetadata("__routeArguments__", type, name);
    const { port } = await open("NATIVE_TOKEN", guarded(mixed, pub));
    expect((await get(port, "/mixed/open")).status).toBe(200);
    for (const path of ["/mixed/closed", "/pub/closed", "/pub/both"]) {
      expect((await get(port, path)).status).toBe(401);
      expect((await get(port, path, BEARER)).status).toBe(200);
    }
  });
  it("the principal exists only behind the guard", async () => {
    const { port } = await open("NATIVE_TOKEN", guarded(controller("forgotten", { any: [[Get(), Public()], answerPrincipal] })));
    expect((await get(port, "/forgotten", BEARER)).status).toBe(500);
    expect(() => principalOf({} as IncomingMessage)).toThrow("needs @Authenticated()");
  });
});

describe("@MeaningfulActivity()", () => {
  const routes = () => {
    const order: string[] = [];
    const product = controller("product", {
      act: [[Post("act"), Authenticated(), MeaningfulActivity()], () => { order.push("handler"); return "done"; }],
      fail: [[Post("fail"), Authenticated(), MeaningfulActivity()], () => { throw new Error("x"); }],
      poll: [[Get("poll"), Authenticated()], () => "polled"],
      forgotten: [[Post("forgotten"), Public(), MeaningfulActivity()], () => { order.push("forgotten"); return "x"; }],
    });
    for (const name of ["act", "fail", "poll", "forgotten"]) Reflect.deleteMetadata("__routeArguments__", product, name);
    return { order, product };
  };
  it("extends after the handler has succeeded, and on no other route", async () => {
    const { order, product } = routes();
    const { port, sessions } = await open("NATIVE_TOKEN", guarded(product));
    sessions.recordActivity.mockImplementation(() => new Promise((done) => { setTimeout(() => { order.push("recorded"); done(true); }, 50); }));
    expect(await send(port, "/product/act", { headers: BEARER })).toMatchObject({ status: 201, text: "done" });
    expect(order).toEqual(["handler", "recorded"]);
    expect(sessions.recordActivity).toHaveBeenCalledExactlyOnceWith(PRINCIPAL);
    await send(port, "/product/fail", { headers: BEARER });
    await get(port, "/product/poll", BEARER);
    await send(port, "/product/act");
    for (const path of [CURRENT, SESSIONS]) await get(port, path, BEARER);
    expect(sessions.recordActivity).toHaveBeenCalledOnce();
  });
  it("records once for a stream, and not after an error, a refusal or for server-sent events", async () => {
    const handled = vi.fn(() => of({ data: 1 }, { data: 2 }));
    const product = controller("streams", {
      values: [[Post("values"), Authenticated(), MeaningfulActivity()], () => of(1, 2, 3)],
      broken: [[Post("broken"), Authenticated(), MeaningfulActivity()], () => joined(from([1]), throwError(() => new Error("x")))],
      empty: [[Post("empty"), Authenticated(), MeaningfulActivity()], () => EMPTY],
      events: [[Sse("events"), Authenticated(), MeaningfulActivity()], handled],
      refused: [[Post("refused"), Authenticated(), MeaningfulActivity()], ((_: unknown, response: ServerResponse) => { response.statusCode = 403; return "no"; })],
    });
    Res({ passthrough: true })(product.prototype as object, "refused", 1);
    const { port, sessions } = await open("NATIVE_TOKEN", guarded(product));
    expect(await send(port, "/streams/values", { headers: BEARER })).toMatchObject({ status: 201, text: "3" });
    expect(sessions.recordActivity).toHaveBeenCalledOnce();
    expect((await send(port, "/streams/empty", { headers: BEARER })).status).toBe(500);
    expect((await send(port, "/streams/broken", { headers: BEARER })).status).toBe(500);
    expect((await send(port, "/streams/refused", { headers: BEARER })).status).toBe(403);
    expect((await get(port, "/streams/events", BEARER)).status).toBe(500);
    expect(handled).not.toHaveBeenCalled();
    expect(sessions.recordActivity).toHaveBeenCalledOnce();
  });
  it("a failure keeps the answer of the product and is reported", async () => {
    const { port, sessions, events } = await open("NATIVE_TOKEN", guarded(routes().product));
    sessions.recordActivity.mockRejectedValue(new IdentityUnavailableError("CONTENTION"));
    expect(await send(port, "/product/act", { headers: BEARER })).toMatchObject({ status: 201, text: "done" });
    expect(events).toMatchObject([{ code: "ACTIVITY_NOT_RECORDED", error: "IdentityUnavailableError" }]);
  });
  it("on a route without a session fails before the handler", async () => {
    const { order, product } = routes();
    const { port } = await open("NATIVE_TOKEN", guarded(product));
    expect((await send(port, "/product/forgotten")).status).toBe(500);
    expect(order).toEqual([]);
  });
});

describe("several mounts", () => {
  const NATIVE = "/native/identity";
  const both = async (second: IdentityTransport, options: { identity?: IdentityModule; path?: string; controllers?: Type[] } = {}) => {
    const fake = fakeIdentity();
    const extra = IdentityNestModule.register({ identity: options.identity ?? fake.identity, transport: second, observe: vi.fn(), path: options.path ?? NATIVE });
    return { ...fake, ...await start(fake.identity, { transport: transportOf("BROWSER_COOKIE"), host: { imports: [extra], controllers: options.controllers ?? [], providers: [{ provide: APP_GUARD, useClass: AccessGuard }] } }) };
  };
  it("each keeps its own profile", async () => {
    const { port } = await both({ profile: "NATIVE_TOKEN" });
    const answers = [await post(port, LOGIN, ACCOUNT, FROM_PAGE), await post(port, LOGIN.replace(BASE, NATIVE), ACCOUNT)];
    expect(answers.map(({ json }) => (json["session"] as { transport: string }).transport)).toEqual(["BROWSER_COOKIE", "NATIVE_TOKEN"]);
    expect(answers.map(({ headers }) => headers["set-cookie"]?.length)).toEqual([2, undefined]);
    expect((await post(port, LOGIN, ACCOUNT)).status).toBe(403);
    expect((await post(port, LOGIN.replace(BASE, NATIVE), ACCOUNT, FROM_PAGE)).status).toBe(403);
    expect((await get(port, CURRENT.replace(BASE, NATIVE), BEARER)).status).toBe(200);
  });
  it("routes of the product accept the tokens of both, and name the profile when one is a BFF", async () => {
    const plain = controller("plain", { mine: [[Get(), Authenticated()], answerPrincipal] });
    const named = controller("named", { mine: [[Get("web"), Authenticated("WEB_BFF")], answerPrincipal], other: [[Get("browser"), Authenticated("BROWSER_COOKIE")], answerPrincipal], none: [[Get("native"), Authenticated("NATIVE_TOKEN")], answerPrincipal] });
    expect((await get((await both({ profile: "NATIVE_TOKEN" }, { controllers: [plain] })).port, "/plain", BEARER)).status).toBe(200);
    const bff = new FakeBff();
    const { port } = await both(transportOf("WEB_BFF", bff), { controllers: [plain, named] });
    const cookie = cookiesOf(await post(port, LOGIN.replace(BASE, NATIVE), ACCOUNT, FROM_PAGE))[0] ?? "";
    const statuses = async (path: string) => [(await get(port, path, BEARER)).status, (await get(port, path, { cookie })).status];
    expect(await statuses("/plain")).toEqual([500, 500]);
    expect(await statuses("/named/web")).toEqual([401, 200]);
    expect(await statuses("/named/browser")).toEqual([200, 401]);
    expect(await statuses("/named/native")).toEqual([500, 500]);
  });
  it.each<[string, IdentityTransport, { identity?: IdentityModule; path?: string }, string]>([
    ["the same profile twice", transportOf("BROWSER_COOKIE"), {}, "its own transport profile"], ["a path inside another", { profile: "NATIVE_TOKEN" }, { path: `${BASE.toUpperCase()}/native` }, "inside another"],
    ["the same path", { profile: "NATIVE_TOKEN" }, { path: BASE }, "inside another"], ["another identity", { profile: "NATIVE_TOKEN" }, { identity: fakeIdentity().identity }, "the same identity"],
  ])("the start refuses %s", async (_, transport, options, message) => { await expect(both(transport, options)).rejects.toThrow(message); });
});

describe("the start refuses", () => {
  const sessions = new FakeBff();
  it.each<[string, unknown, object[]]>([
    ["no profile", {}, [{ path: "transport.profile", reason: "MISSING" }]], ["an unknown profile", { profile: "constructor" }, [{ path: "transport.profile", reason: "INVALID" }]],
    ["no origins", { profile: "BROWSER_COOKIE" }, [{ path: "transport.allowedOrigins", reason: "MISSING" }]],
    ...[[], ["*"], "https://app.example.test", [`${PAGE}/`], ["http://app.example.test"], ["null"], [PAGE, ""], ["https://APP.example.test"], ["http://localhost.example.test"], ["http://127.0.0.1"], [/app/], ["https://*.example.test"], Array(1)]
      .map((allowedOrigins): [string, unknown, object[]] => [`the origins ${JSON.stringify(allowedOrigins)}`, { profile: "BROWSER_COOKIE", allowedOrigins }, [{ path: "transport.allowedOrigins", reason: "INVALID" }]]),
    ["a native mount with origins", { profile: "NATIVE_TOKEN", allowedOrigins: [PAGE] }, [{ path: "transport.allowedOrigins", reason: "UNKNOWN_FIELD" }]],
    ["a BFF without sessions", { profile: "WEB_BFF", allowedOrigins: [PAGE] }, [{ path: "transport.sessions", reason: "MISSING" }]], ["a BFF with half a port", { profile: "WEB_BFF", allowedOrigins: [PAGE], sessions: { store: sessions.store } }, [{ path: "transport.sessions", reason: "INVALID" }]],
  ])("%s", async (_, transport, problems) => {
    await expect(start(fakeIdentity().identity, { transport: transport as IdentityTransport })).rejects.toMatchObject({ name: "IdentityConfigurationError", problems });
  });
  it("nothing for localhost during development", async () => {
    await start(fakeIdentity().identity, { transport: { profile: "BROWSER_COOKIE", allowedOrigins: [PAGE, "http://localhost:3001", "http://localhost"] } });
  });
});

it("a body parser of the product still works for its own routes behind the guard", async () => {
  const addParser = (app: INestApplication) => { (app as INestApplication & { useBodyParser(type: string): void }).useBodyParser("json"); };
  const { port } = await open("NATIVE_TOKEN", { ...guarded(controller("product", { change: [[Post(), Authenticated()], answerPrincipal] })), after: addParser });
  expect((await post(port, "/product", { a: 1 }, BEARER)).status).toBe(201);
});
