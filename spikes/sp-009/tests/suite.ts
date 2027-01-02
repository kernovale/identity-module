// Real Chromium and real WebKit. Each test starts with an empty browser profile.
import type { Browser, BrowserContext, BrowserType, Page } from "playwright";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { API, APP, TestServer } from "../src/server.ts";

const DAY = 86_400;
export const browserTests = (type: BrowserType) => describe(type.name(), () => {
  const server = new TestServer();
  let browser: Browser; let context: BrowserContext; let app: Page;
  beforeAll(async () => { await server.start(); browser = await type.launch({ proxy: { server: server.proxyUrl } }); });
  afterAll(async () => { await browser.close(); server.stop(); });
  beforeEach(async () => {
    server.seen.length = 0;
    Object.assign(server, { cors: "exact", outage: false, meet: 0, allowedOrigins: [APP] });
    context = await browser.newContext({ ignoreHTTPSErrors: true });
    app = await context.newPage();
    await app.goto(APP);
  });
  afterEach(() => context.close());

  /** A request by a script of the page. "blocked" means that the script could not read an answer. */
  const call = (page: Page, url: string, { csrf = "1", method = "POST", mode }: { csrf?: string | null; method?: string; mode?: RequestMode } = {}) => page.evaluate(async ([to, header, verb, how]) => {
    try {
      const r = await fetch(to, { method: verb, credentials: "include", ...(how ? { mode: how } : {}), headers: header === null ? {} : { "X-Identity-CSRF": header } });
      const text = await r.text();
      return { status: r.status, body: text ? JSON.parse(text) as Record<string, unknown> : undefined };
    } catch { return "blocked" as const; }
  }, [url, csrf, method, mode] as const);
  const status = (answer: Awaited<ReturnType<typeof call>>) => (answer === "blocked" ? answer : answer.status);
  const jar = async () => new Map((await context.cookies()).map((c) => [c.name, c]));
  const last = (path: string) => server.seen.filter((s) => s.path === path && s.method === "POST").at(-1);
  const at = async (origin: string) => { const page = await context.newPage(); await page.goto(origin); return page; };
  const login = async () => expect(status(await call(app, `${API}/auth/login`))).toBe(200);

  describe("cookies", () => {
    it("are created with every attribute, for this host only, and no script can read them", async () => {
      await login();
      const cookies = await jar();
      expect([...cookies.keys()].sort()).toEqual(["__Host-identity_device", "__Host-identity_refresh"]);
      for (const [name, seconds] of [["__Host-identity_refresh", DAY], ["__Host-identity_device", 90 * DAY]] as const) {
        const c = cookies.get(name)!;
        expect(c).toMatchObject({ domain: "api.example.test", path: "/", secure: true, httpOnly: true, sameSite: "Strict" });
        expect(Math.abs(c.expires - Date.now() / 1000 - seconds)).toBeLessThan(10);
      }
      for (const origin of [APP, API]) expect(await (await at(origin)).evaluate(() => document.cookie)).toBe("");
    });
    it("go to the API, not to the product or a sibling", async () => {
      await login();
      await call(app, `${API}/sessions/refresh`);
      expect([...last("/sessions/refresh")!.cookies].sort()).toEqual(["__Host-identity_device", "__Host-identity_refresh"]);
      await at("https://other.example.test"); await at(APP);
      for (const host of ["other.example.test", "app.example.test"]) expect(server.seen.filter((s) => s.host === host && s.path === "/").at(-1)!.cookies).toEqual([]);
    });
    it("rotate, and a new page signs in again with the cookie alone", async () => {
      await login();
      const first = (await jar()).get("__Host-identity_refresh")!;
      server.sessions.at(-1)!.created -= 600_000; // the login was ten minutes ago
      await app.reload();
      const answer = await call(app, `${API}/sessions/refresh`);
      expect(answer).toMatchObject({ status: 200, body: { transport: "BROWSER_COOKIE" } });
      const second = (await jar()).get("__Host-identity_refresh")!;
      expect(second.value).not.toBe(first.value);
      expect((await context.cookies()).filter((c) => c.name === "__Host-identity_refresh")).toHaveLength(1);
      expect(JSON.stringify(answer)).not.toContain(second.value);
      expect(Math.abs(first.expires - second.expires - 600)).toBeLessThan(5); // ends with the absolute deadline, not later
    });
    it("logout clears the refresh cookie and keeps the device", async () => {
      await login();
      expect(status(await call(app, `${API}/sessions/logout`))).toBe(204);
      expect([...(await jar()).keys()]).toEqual(["__Host-identity_device"]);
      expect(server.sessions.at(-1)!.live).toBe(false);
      expect(status(await call(app, `${API}/sessions/logout`))).toBe(204);
    });
    it("an invalid refresh clears the cookie, an outage does not", async () => {
      await login();
      server.outage = true;
      expect(await call(app, `${API}/sessions/refresh`)).toMatchObject({ status: 503, body: { retrySafe: true } });
      expect((await jar()).has("__Host-identity_refresh")).toBe(true);
      server.outage = false;
      expect(status(await call(app, `${API}/sessions/refresh`))).toBe(200);
      server.sessions.at(-1)!.live = false;
      expect(status(await call(app, `${API}/sessions/refresh`))).toBe(401);
      expect((await jar()).has("__Host-identity_refresh")).toBe(false);
    });
    it("a second login replaces the session and keeps the device", async () => {
      await login();
      const [session, device] = [server.sessions.at(-1)!, (await jar()).get("__Host-identity_device")!.value];
      await login();
      expect(session.live).toBe(false);
      expect((await jar()).get("__Host-identity_device")!.value).toBe(device);
    });
    it("a sibling application cannot plant one", async () => {
      const other = await at("https://other.example.test");
      await other.evaluate(() => { for (const end of ["Domain=example.test; Path=/; Secure", "Path=/; Secure; Domain=api.example.test", "Path=/sessions; Secure", "Path=/"]) document.cookie = `__Host-identity_refresh=planted; ${end}`; });
      expect((await context.cookies(API)).filter((c) => c.value === "planted")).toEqual([]);
    });
  });

  describe("CSRF", () => {
    const PATHS = ["/auth/login", "/sessions/refresh", "/sessions/logout"];
    it.each(PATHS)("%s needs our header and a listed origin", async (path) => {
      await login();
      const session = server.sessions.at(-1)!;
      for (const csrf of [null, "0", "1, 1", ""]) expect(status(await call(app, `${API}${path}`, { csrf }))).toBe(403);
      server.allowedOrigins = ["https://app.example.test.evil.test", "https://example.test", "https://app.example.test:8443", "http://app.example.test"];
      expect(status(await call(app, `${API}${path}`))).toBe(403);
      expect(session.live).toBe(true);
      expect(server.sessions.at(-1)).toBe(session); // and no new one
    });

    it.each(["https://app.example.test.evil.test", "https://app.example.test:8443"])("a page on the similar origin %s changes nothing", async (origin) => {
      await login();
      server.cors = "reflects everything"; // so the browser sends the request with our header
      const [session, n] = [server.sessions.at(-1)!, server.sessions.length];
      const attacker = await at(origin);
      for (const path of PATHS) {
        expect(status(await call(attacker, `${API}${path}`))).toBe(403);
        expect(last(path)).toMatchObject({ origin, status: 403 });
      }
      expect(session.live && session.used.size === 0 && server.sessions.length === n).toBe(true);
    });
    it("the origin is compared exactly", async () => {
      // Sent without a page, because a browser would never write some of these.
      for (const origin of ["http://app.example.test", "https://app.example.test/", "https://APP.example.test", "https://app.example.tes", "https://xapp.example.test", "https://example.test", "https://app.example.test, https://evil.test", ""]) {
        expect((await context.request.post(`${API}/auth/login`, { headers: { "X-Identity-CSRF": "1", Origin: origin } })).status()).toBe(403);
      }
      expect((await context.request.post(`${API}/auth/login`, { headers: { "X-Identity-CSRF": "1", Origin: APP } })).status()).toBe(200);
    });

    describe.each(["exact", "reflects everything"] as const)("the CORS setup of the Host %s", (cors) => {
      it.each([["https://evil.test", false], ["https://other.example.test", true]] as const)("scripts on %s change nothing", async (origin, sameSite) => {
        await login();
        server.cors = cors;
        const attacker = await at(origin);
        const [session, n] = [server.sessions.at(-1)!, server.sessions.length];
        for (const path of PATHS) {
          // With our header the browser asks first. Without it the request is sent at once.
          expect([403, "blocked"]).toContain(status(await call(attacker, `${API}${path}`)));
          await call(attacker, `${API}${path}`, { csrf: null, mode: "no-cors" });
          expect(last(path)).toMatchObject({ origin, status: 403, code: "CSRF_REJECTED" });
          // Why the Origin check is needed: a sibling is the same site, so SameSite does not stop the cookie.
          expect(last(path)!.cookies.includes("__Host-identity_refresh")).toBe(sameSite);
        }
        expect(session.live && session.used.size === 0 && server.sessions.length === n).toBe(true);
      });
    });

    it.each(["https://evil.test", "https://other.example.test"])("a form on %s changes nothing and logs nobody in", async (origin) => {
      for (const path of PATHS) {
        const attacker = await at(origin);
        const n = server.sessions.length;
        await Promise.all([attacker.waitForURL(`${API}${path}`), attacker.evaluate((to) => { const form = document.querySelector("form")!; form.action = to; form.submit(); }, `${API}${path}`)]);
        expect(last(path)).toMatchObject({ origin, status: 403 });
        expect(server.sessions).toHaveLength(n);
      }
      expect(await context.cookies()).toEqual([]);
    });
    it("a sandboxed frame has the origin null and is refused", async () => {
      await login();
      const attacker = await at("https://evil.test");
      const sent = attacker.waitForRequest(`${API}/sessions/logout`);
      await attacker.evaluate((to) => { const frame = document.createElement("iframe"); frame.sandbox.add("allow-scripts", "allow-forms"); frame.srcdoc = `<form method=post action="${to}"></form><script>document.forms[0].submit()</script>`; document.body.append(frame); }, `${API}/sessions/logout`);
      await sent;
      await expect.poll(() => last("/sessions/logout")?.status).toBe(403);
      expect(last("/sessions/logout")!.origin).toBe("null");
      expect(server.sessions.at(-1)!.live).toBe(true);
    });
    it("our header does not make up for the origin null or a missing origin", async () => {
      await login();
      server.cors = "reflects everything"; // so the browser lets the script send our header
      const attacker = await at("https://evil.test");
      const answers = await attacker.evaluate((to) => new Promise<unknown>((resolve) => {
        addEventListener("message", (event) => { resolve(event.data); });
        const frame = document.createElement("iframe");
        frame.sandbox.add("allow-scripts");
        frame.srcdoc = `<script>fetch("${to}",{method:"POST",credentials:"include",headers:{"X-Identity-CSRF":"1"}}).then(r=>parent.postMessage(r.status,"*"),()=>parent.postMessage("blocked","*"))</script>`;
        document.body.append(frame);
      }), `${API}/auth/login`);
      expect(answers).toBe(403);
      expect(last("/auth/login")).toMatchObject({ origin: "null", status: 403 });
      // A browser always sends an origin with POST, so this request is made without one.
      const sent = await context.request.post(`${API}/sessions/logout`, { headers: { "X-Identity-CSRF": "1" } });
      expect(sent.status()).toBe(403);
      expect(last("/sessions/logout")!.origin).toBeUndefined();
      expect(server.sessions.at(-1)!.live).toBe(true);
    });
    it("a native mount refuses every page", async () => {
      server.cors = "reflects everything";
      for (const origin of [APP, "https://evil.test"]) expect(status(await call(await at(origin), `${API}/native/auth/login`))).toBe(403);
    });
  });

  describe("WEB_BFF", () => {
    it("the browser gets one opaque cookie and never a token", async () => {
      const answer = await call(app, "/bff/login");
      expect(answer).toEqual({ status: 200, body: { transport: "WEB_BFF" } });
      expect(await context.cookies()).toEqual([expect.objectContaining({ name: "__Host-identity_bff", domain: "app.example.test", httpOnly: true, secure: true, sameSite: "Strict" })]);
      expect((await context.cookies())[0]!.value).not.toBe(server.sessions.at(-1)!.current);
      expect(status(await call(app, "/bff/change"))).toBe(200);
      expect(status(await call(app, "/bff/change", { csrf: null }))).toBe(403);
      const other = await at("https://other.example.test");
      await call(other, `${APP}/bff/change`, { csrf: null, mode: "no-cors" });
      expect(last("/bff/change")).toMatchObject({ status: 403, cookies: ["__Host-identity_bff"] });
      expect(status(await call(app, "/bff/logout"))).toBe(204);
      expect(await context.cookies()).toEqual([]);
    });
    it("login, change and logout all need our header and the own origin", async () => {
      const other = await at("https://other.example.test");
      const n = server.sessions.length;
      const refused = async (path: string) => {
        expect(status(await call(app, path, { csrf: null }))).toBe(403);
        await call(other, `${APP}${path}`, { csrf: null, mode: "no-cors" });
        expect(last(path)).toMatchObject({ origin: "https://other.example.test", status: 403 });
        expect((await context.request.post(`${APP}${path}`, { headers: { "X-Identity-CSRF": "1", Origin: "https://other.example.test" } })).status()).toBe(403);
      };
      await refused("/bff/login");
      expect(server.sessions).toHaveLength(n);
      expect(await context.cookies()).toEqual([]);
      await call(app, "/bff/login");
      await refused("/bff/change"); await refused("/bff/logout");
      expect(server.sessions.at(-1)!.live).toBe(true);
      expect(await context.cookies()).toHaveLength(1);
    });
    it("CONSEQUENCE of SameSite=Strict: a link from another site arrives without the cookie, the next request has it", async () => {
      await call(app, "/bff/login");
      const mail = await at("https://evil.test");
      await mail.evaluate((to) => { const a = document.createElement("a"); a.href = to; a.textContent = "open"; document.body.append(a); }, `${APP}/`);
      await Promise.all([mail.waitForURL(`${APP}/`), mail.click("a")]);
      expect(server.seen.filter((s) => s.host === "app.example.test" && s.path === "/").at(-1)!.cookies).toEqual([]);
      expect(status(await call(mail, "/bff/me", { method: "GET" }))).toBe(200);
    });
  });

  describe("rules for clients", () => {
    it("CONTROL: two tabs that refresh at the same moment end the session", async () => {
      await login();
      const session = server.sessions.at(-1)!;
      const tab = await at(APP);
      server.meet = 2; // both requests have left with the same cookie before one is answered
      const results = await Promise.all([app, tab].map(async (page) => status(await call(page, `${API}/sessions/refresh`))));
      expect(results.sort()).toEqual([200, 401]);
      expect(session.live).toBe(false);
    });
    it("with a Web Lock around the refresh, five tabs all succeed", async () => {
      await login();
      const tabs = [app, ...await Promise.all(Array.from({ length: 4 }, () => at(APP)))];
      const results = await Promise.all(tabs.map((tab) => tab.evaluate((to) => navigator.locks.request("identity-refresh", async () =>
        (await fetch(to, { method: "POST", credentials: "include", headers: { "X-Identity-CSRF": "1" } })).status), `${API}/sessions/refresh`)));
      expect(results).toEqual(Array(5).fill(200));
      expect(server.sessions.at(-1)!.live).toBe(true);
    });
    it("page and API on different sites do not work, as documented: the cookie is never sent", async () => {
      server.cors = "reflects everything"; server.allowedOrigins = ["https://evil.test"];
      const foreign = await at("https://evil.test");
      expect(status(await call(foreign, `${API}/auth/login`))).toBe(200);
      expect(status(await call(foreign, `${API}/sessions/refresh`))).toBe(401);
      expect(last("/sessions/refresh")!.cookies).toEqual([]);
    });
  });
});
