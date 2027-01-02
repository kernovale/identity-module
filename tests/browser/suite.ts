/// <reference lib="dom" />
/// <reference lib="dom.iterable" />
// SEC-004 and API-002 with everything real: the example application, PostgreSQL, and two browsers. Each test starts with an empty browser profile.
import type { Browser, BrowserContext, BrowserType, Page } from "playwright";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { API, APP, createWorld, FOREIGN, SIBLING, type World } from "./world.js";

const DAY = 86_400;
const BASE = "/api/v1/identity";
const [REGISTER, CONFIRM, LOGIN, REFRESH, LOGOUT, CURRENT] = [`${BASE}/auth/register`, `${BASE}/auth/email-verification/confirm`, `${BASE}/auth/login`, `${BASE}/sessions/refresh`, `${BASE}/sessions/logout`, `${BASE}/sessions/current`];
const CHANGES = [LOGIN, REFRESH, LOGOUT];
const ACCOUNT = { email: "owner@example.test", password: "violet harbour lantern" };
const [REFRESH_COOKIE, DEVICE_COOKIE, BFF_COOKIE] = ["__Host-identity_refresh", "__Host-identity_device", "__Host-identity_bff"] as const;

interface Call { readonly csrf?: string | null; readonly method?: string; readonly mode?: "no-cors"; readonly body?: object; readonly token?: string }
interface Answer { readonly status: number; readonly body: Record<string, unknown>; readonly headers: Record<string, string> }
/** A request by a script of the page. Status 0 means that the script could not read an answer. */
const call = (page: Page, url: string, { csrf = "1", method = "POST", mode, body, token }: Call = {}): Promise<Answer> => page.evaluate(async ([to, header, verb, how, content, bearer]) => {
  try {
    const answer = await fetch(to, { method: verb, credentials: "include", ...(how && { mode: how }), ...(content !== undefined && { body: content }),
      headers: { ...(header !== null && { "X-Identity-CSRF": header }), ...(content !== undefined && how === undefined && { "Content-Type": "application/json" }), ...(bearer !== undefined && { Authorization: `Bearer ${bearer}` }) } });
    const text = await answer.text();
    return { status: answer.status, body: (text === "" ? {} : JSON.parse(text)) as Record<string, unknown>, headers: Object.fromEntries(answer.headers.entries()) };
  } catch {
    return { status: 0, body: {}, headers: {} };
  }
}, [url, csrf, method, mode, body && JSON.stringify(body), token] as const);
const tokenOf = ({ body }: Answer) => ((body["session"] ?? body) as { accessToken: string }).accessToken;

export const browserTests = (type: BrowserType) => { describe(type.name(), () => {
  let world: World;
  let browser: Browser;
  let context: BrowserContext;
  let app: Page;
  const at = async (origin: string) => { const page = await context.newPage(); await page.goto(origin); return page; };
  const open = async () => { world.client++; context = await browser.newContext({ ignoreHTTPSErrors: true }); app = await at(APP); };
  const jar = async () => new Map((await context.cookies()).map((cookie) => [cookie.name, cookie]));
  const login = async () => { const answer = await call(app, API + LOGIN, { body: ACCOUNT }); expect(answer.status).toBe(200); return tokenOf(answer); };
  const loginBff = async () => { const answer = await call(app, LOGIN, { body: ACCOUNT }); expect(answer.status).toBe(200); return answer; };
  const live = async () => (await world.sessions()).filter(({ reason }) => reason === null).length;
  /** Runs the attack and expects that nothing in the database changed. */
  const unchanged = async (attack: () => Promise<unknown>) => {
    const state = async () => [await world.sessions(), await world.tokens()];
    const before = await state();
    await attack();
    expect(await state()).toEqual(before);
  };

  beforeAll(async () => {
    world = await createWorld();
    browser = await type.launch({ proxy: { server: world.proxyUrl } });
    await open();
    // The whole way of a new user, in the browser.
    expect((await call(app, API + REGISTER, { body: ACCOUNT, csrf: null })).status).toBe(202);
    await vi.waitFor(() => { expect(world.mails).toHaveLength(1); }, { timeout: 15_000 });
    await app.goto(world.link());
    expect(await app.evaluate(() => location.pathname)).toBe("/verify");
    const proofToken = await app.evaluate(() => location.hash.slice("#proof=".length));
    expect(proofToken).toHaveLength(43);
    expect(world.seen.filter(({ url, referer }) => `${url} ${referer}`.includes(proofToken))).toEqual([]);
    expect((await call(app, API + LOGIN, { body: ACCOUNT })).body["code"]).toBe("AUTHENTICATION_FAILED");
    expect((await call(app, API + CONFIRM, { body: { verificationAction: "CONFIRM_EXISTING_CREDENTIAL", proofToken, password: ACCOUNT.password }, csrf: null })).status).toBe(204);
    await context.close();
  }, 90_000);
  afterAll(async () => { await browser.close(); await world.close(); });
  beforeEach(async () => {
    await world.db.query("DELETE FROM identity.sessions");
    world.seen.length = 0;
    world.cors = "exact";
    await open();
  });
  afterEach(() => context.close());

  describe("BROWSER_COOKIE", () => {
    it("signs in, uses a route of the product, and signs out", async () => {
      const token = await login();
      expect((await call(app, API + CURRENT, { method: "GET", csrf: null, token })).body).toMatchObject({ current: true });
      expect((await call(app, `${API}/notes`, { csrf: null, token, body: { text: "milk" } })).status).toBe(201);
      expect((await call(app, `${API}/notes`, { method: "GET", csrf: null })).body["code"]).toBe("SESSION_INVALID");
      expect((await call(app, API + LOGOUT)).status).toBe(204);
      expect((await call(app, API + CURRENT, { method: "GET", csrf: null, token })).status).toBe(401);
      expect([...(await jar()).keys()]).toEqual([DEVICE_COOKIE]);
      expect(await world.sessions()).toMatchObject([{ reason: "LOGOUT" }]);
      // Again, which changes nothing.
      expect((await call(app, API + LOGOUT)).status).toBe(204);
    });
    it("cookies have every attribute, belong to this host only, and no script can read them", async () => {
      const answer = await call(app, API + LOGIN, { body: ACCOUNT });
      const cookies = await jar();
      expect([...cookies.keys()].sort()).toEqual([DEVICE_COOKIE, REFRESH_COOKIE]);
      for (const [name, seconds] of [[REFRESH_COOKIE, DAY], [DEVICE_COOKIE, 90 * DAY]] as const) {
        const cookie = cookies.get(name);
        expect(cookie).toMatchObject({ domain: "api.example.com", path: "/", secure: true, httpOnly: true, sameSite: "Strict" });
        expect(Math.abs((cookie?.expires ?? 0) - Date.now() / 1000 - seconds)).toBeLessThan(15);
        expect(JSON.stringify(answer)).not.toContain(cookie?.value);
      }
      for (const origin of [APP, API]) expect(await (await at(origin)).evaluate(() => document.cookie)).toBe("");
      await call(app, API + REFRESH);
      expect([...world.last(REFRESH)?.cookies ?? []].sort()).toEqual([DEVICE_COOKIE, REFRESH_COOKIE]);
      await at(SIBLING);
      await at(APP);
      for (const host of ["other.example.com", "app.example.com"]) expect(world.seen.filter((item) => item.host === host && item.path === "/").at(-1)?.cookies).toEqual([]);
    });
    it("a reloaded page signs in with the cookie alone, which ends with the absolute deadline", async () => {
      await login();
      const first = (await jar()).get(REFRESH_COOKIE);
      // The login was ten minutes ago.
      await world.db.query("UPDATE identity.sessions SET absolute_expires_at = absolute_expires_at - interval '10 minutes'");
      await app.reload();
      const answer = await call(app, API + REFRESH);
      expect(answer.body).toEqual({ transport: "BROWSER_COOKIE", accessToken: expect.any(String) as unknown, expiresIn: 300 });
      const second = (await jar()).get(REFRESH_COOKIE);
      expect(second?.value).not.toBe(first?.value);
      expect((await context.cookies()).filter(({ name }) => name === REFRESH_COOKIE)).toHaveLength(1);
      expect(Math.abs((first?.expires ?? 0) - (second?.expires ?? 0) - 600)).toBeLessThan(15);
      expect((await call(app, API + CURRENT, { method: "GET", csrf: null, token: tokenOf(answer) })).status).toBe(200);
    });
    it("an outage keeps the cookie, an ended session clears it", async () => {
      const token = await login();
      // A route that needs no database itself, so a remembered session would show.
      expect((await call(app, `${API}/notes`, { method: "GET", csrf: null, token })).status).toBe(200);
      await world.outage(async () => {
        expect(await call(app, API + REFRESH)).toMatchObject({ status: 503, body: { retrySafe: true } });
        expect((await call(app, `${API}/notes`, { method: "GET", csrf: null, token })).status).toBe(503);
        expect((await call(app, API + LOGOUT)).status).toBe(503);
      });
      expect((await jar()).has(REFRESH_COOKIE)).toBe(true);
      expect((await call(app, API + REFRESH)).status).toBe(200);
      await world.db.query("UPDATE identity.sessions SET revoked_at = now(), revoked_reason = 'REVOKED_BY_OWNER'");
      expect((await call(app, API + REFRESH)).body["code"]).toBe("SESSION_INVALID");
      expect([...(await jar()).keys()]).toEqual([DEVICE_COOKIE]);
    });
    it("a second login replaces the session and keeps the device", async () => {
      await login();
      const device = (await jar()).get(DEVICE_COOKIE)?.value;
      await login();
      expect((await world.sessions()).map(({ reason }) => reason)).toEqual(["REPLACED", null]);
      expect((await jar()).get(DEVICE_COOKIE)?.value).toBe(device);
    });
    it("the page can read how long it must wait", async () => {
      const wrong = { ...ACCOUNT, email: "nobody@example.test", password: "a wrong long password" };
      // The limit counts by the minute. A second round is needed when a minute ends in between.
      for (let round = 0; round < 2; round++) {
        await call(app, API + LOGIN, { body: wrong });
        await world.db.query("UPDATE identity.rate_limit_buckets SET count = 30 WHERE scope = 'LOGIN_IP'");
        const answer = await call(app, API + LOGIN, { body: wrong });
        if (answer.status !== 429) continue;
        expect(Number(answer.headers["retry-after"])).toBeGreaterThan(0);
        return;
      }
      expect.unreachable("the limit was never reached");
    });
    it("a sibling application cannot plant a cookie", async () => {
      await (await at(SIBLING)).evaluate((name) => { for (const end of ["Domain=example.com; Path=/; Secure", "Path=/; Secure; Domain=api.example.com", "Path=/api; Secure", "Path=/"]) document.cookie = `${name}=planted; ${end}`; }, REFRESH_COOKIE);
      expect((await context.cookies(API)).filter(({ value }) => value === "planted")).toEqual([]);
    });
  });

  describe("CSRF", () => {
    it.each(CHANGES)("%s needs our header", async (path) => {
      await login();
      await unchanged(async () => {
        for (const csrf of [null, "0", "1, 1", ""]) expect((await call(app, API + path, { csrf, body: path === LOGIN ? ACCOUNT : {} })).body["code"]).toBe("CSRF_REJECTED");
      });
    });
    describe.each(["exact", "reflects everything"] as const)("when the CORS setup of the Host is %s", (cors) => {
      it.each([[FOREIGN, false], [SIBLING, true], ["https://app.example.com.example.org", false], [`${APP}:8443`, true]] as const)("scripts on %s change nothing", async (origin, sameSite) => {
        await login();
        world.cors = cors;
        const attacker = await at(origin);
        await unchanged(async () => {
          for (const path of CHANGES) {
            // With our header the browser asks first. Without it, the request is sent at once.
            expect((await call(attacker, API + path, { body: ACCOUNT })).status).toBe(cors === "exact" ? 0 : 403);
            await call(attacker, API + path, { csrf: null, mode: "no-cors", body: ACCOUNT });
            expect(world.last(path)).toMatchObject({ origin, status: 403, code: "CSRF_REJECTED" });
            // Why SameSite is not enough: a sibling is the same site, so the browser sends the cookie.
            expect(world.last(path)?.cookies.includes(REFRESH_COOKIE)).toBe(sameSite);
          }
        });
      });
    });
    it.each([FOREIGN, SIBLING])("a form on %s changes nothing and signs nobody in", async (origin) => {
      await unchanged(async () => {
        for (const path of CHANGES) {
          const attacker = await at(origin);
          await Promise.all([attacker.waitForURL(API + path), attacker.evaluate((to) => { const [form] = document.forms; if (form) { form.action = to; form.submit(); } }, API + path)]);
          expect(world.last(path)).toMatchObject({ origin, status: 403, code: "CSRF_REJECTED" });
        }
      });
      expect(await context.cookies()).toEqual([]);
    });
    it("a sandboxed frame has the origin null and is refused, also with our header", async () => {
      await login();
      world.cors = "reflects everything";
      const attacker = await at(FOREIGN);
      await unchanged(async () => {
        const answer = await attacker.evaluate((to) => new Promise<unknown>((done) => {
          addEventListener("message", (event) => { done(event.data); });
          const frame = document.createElement("iframe");
          frame.sandbox.add("allow-scripts");
          frame.srcdoc = `<script>fetch("${to}",{method:"POST",credentials:"include",headers:{"X-Identity-CSRF":"1"}}).then(r=>parent.postMessage(r.status,"*"),()=>parent.postMessage("blocked","*"))</script>`;
          document.body.append(frame);
        }), API + LOGOUT);
        expect(answer).toBe(403);
        expect(world.last(LOGOUT)).toMatchObject({ origin: "null", code: "CSRF_REJECTED" });
      });
    });
    it("a native mount refuses every page", async () => {
      world.cors = "reflects everything";
      for (const origin of [APP, FOREIGN]) for (const path of CHANGES) {
        expect((await call(await at(origin), API + path.replace("/api/", "/native/"), { body: ACCOUNT })).body["code"]).toBe("CSRF_REJECTED");
      }
      expect(await world.sessions()).toEqual([]);
    });
  });

  describe("WEB_BFF", () => {
    it("the browser gets one opaque cookie and never a token", async () => {
      const answer = await loginBff();
      expect(answer.body).toEqual({ kind: "AUTHENTICATED", session: { transport: "WEB_BFF" } });
      const cookies = await context.cookies();
      expect(cookies.map(({ name }) => name).sort()).toEqual([BFF_COOKIE, DEVICE_COOKIE]);
      for (const cookie of cookies) expect(cookie).toMatchObject({ domain: "app.example.com", path: "/", httpOnly: true, secure: true, sameSite: "Strict" });
      expect(await app.evaluate(() => document.cookie)).toBe("");
      expect((await call(app, CURRENT, { method: "GET", csrf: null })).body).toMatchObject({ current: true });
      expect((await call(app, "/notes", { body: { text: "milk" } })).status).toBe(201);
      expect((await call(app, REFRESH)).status).toBe(404);
      expect((await call(app, LOGOUT)).status).toBe(204);
      expect([...(await jar()).keys()]).toEqual([DEVICE_COOKIE]);
      expect(await live()).toBe(0);
      expect((await call(app, "/notes", { method: "GET" })).status).toBe(401);
    });
    it("login, a route of the product and logout refuse the sibling, whose requests carry the cookie", async () => {
      await loginBff();
      const sibling = await at(SIBLING);
      await unchanged(async () => {
        for (const cors of ["exact", "reflects everything"] as const) for (const path of [LOGIN, "/notes", LOGOUT]) {
          world.cors = cors;
          expect((await call(app, path, { csrf: null, body: ACCOUNT })).status).toBe(403);
          await call(sibling, APP + path, { csrf: null, mode: "no-cors", body: ACCOUNT });
          expect(world.last(path)).toMatchObject({ origin: SIBLING, status: 403, code: "CSRF_REJECTED" });
          expect(world.last(path)?.cookies).toContain(BFF_COOKIE);
          expect((await call(sibling, APP + path, { body: ACCOUNT })).status).toBe(cors === "exact" ? 0 : 403);
        }
      });
      expect((await call(app, "/notes", { method: "GET" })).status).toBe(200);
    });
    it("CONSEQUENCE of SameSite=Strict: a link from another site arrives without the cookie, the next request has it", async () => {
      await loginBff();
      const mail = await at(FOREIGN);
      await mail.evaluate((to) => { const link = document.createElement("a"); link.href = to; link.textContent = "open"; document.body.append(link); }, `${APP}/`);
      await Promise.all([mail.waitForURL(`${APP}/`), mail.click("a")]);
      expect(world.seen.filter(({ host, path }) => host === "app.example.com" && path === "/").at(-1)?.cookies).toEqual([]);
      expect((await call(mail, CURRENT, { method: "GET" })).status).toBe(200);
    });
  });

  describe("rules for clients", () => {
    it("CONTROL: two tabs that refresh at the same moment end the session", async () => {
      await login();
      const tab = await at(APP);
      // Both requests have left with the same cookie before one is answered.
      world.meet = { path: REFRESH, count: 2 };
      const answers = await Promise.all([app, tab].map((page) => call(page, API + REFRESH)));
      expect(answers.map(({ status }) => status).sort()).toEqual([200, 401]);
      expect(await world.sessions()).toMatchObject([{ reason: "REFRESH_REUSE" }]);
    });
    it("with a Web Lock around the refresh, five tabs all succeed", async () => {
      await login();
      const tabs = [app, ...await Promise.all(Array.from({ length: 4 }, () => at(APP)))];
      const statuses = await Promise.all(tabs.map((tab) => tab.evaluate((to) => navigator.locks.request("identity", async () =>
        (await fetch(to, { method: "POST", credentials: "include", headers: { "X-Identity-CSRF": "1" } })).status), API + REFRESH)));
      expect(statuses).toEqual(Array(5).fill(200));
      expect(await live()).toBe(1);
    });
  });

  it("no address and no output of a process holds a secret", async () => {
    const secrets = [ACCOUNT.email, ACCOUNT.password];
    const remember = async (...answers: Answer[]) => { secrets.push(...answers.map(tokenOf), ...(await context.cookies()).map(({ value }) => value)); };
    await remember(await call(app, API + LOGIN, { body: ACCOUNT }));
    await remember(await call(app, API + REFRESH));
    // Again, now with cookies.
    await remember(await call(app, API + LOGIN, { body: ACCOUNT }));
    for (let i = 0; i < 2; i++) { await call(app, LOGIN, { body: ACCOUNT }); await remember(); }
    await call(app, "/notes", { method: "GET" });
    for (const path of [API + LOGOUT, LOGOUT]) expect((await call(app, path)).status).toBe(204);
    await app.reload();
    expect(new Set(secrets).size).toBeGreaterThan(7);
    const places = { output: world.output(), addresses: world.seen.map(({ url, referer }) => `${url} ${referer}`).join("\n") };
    expect(places.output).toContain("API_STARTED");
    // The tokens that the BFF keeps to itself. `leaks.test.ts` searches for their values.
    expect(places.output).not.toMatch(/eyJ[\w-]+\.[\w-]+\./);
    expect(places.addresses).toContain(REFRESH);
    for (const text of Object.values(places)) for (const secret of secrets) for (const form of [secret, encodeURIComponent(secret)]) expect(text).not.toContain(form);
  });
}); };
