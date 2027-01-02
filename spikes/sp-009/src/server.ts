// The names need a public domain ending. WebKit on Linux does not know ".test" and then treats app and api as two sites.
// EXPERIMENTAL candidate for the browser transport of M3 (Checkpoint A, A7). Sessions live in memory; the rules of cookies and CSRF are what is tested.
//
//   app.example.com    page of the product, and its BFF under /bff
//   api.example.com    the module with the profile BROWSER_COOKIE, and a native mount under /native
//   other.example.com  another application of the same site, as an attacker who took it over
//   example.org           a foreign site
import { execFileSync } from "node:child_process";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer as createProxy, type IncomingMessage, type ServerResponse } from "node:http";
import { createServer } from "node:https";
import { connect, type AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

export const APP = "https://app.example.com";
export const API = "https://api.example.com";
const ABSOLUTE_SECONDS = 86_400;
const DEVICE_SECONDS = 90 * 86_400;

interface Session { readonly id: string; current: string; readonly used: Set<string>; live: boolean; created: number }
export interface Seen { readonly method: string; readonly host: string; readonly path: string; readonly origin: string | undefined; readonly cookies: readonly string[]; status: number; code: string | undefined }

// --- The rules under test ------------------------------------------------------

/** No option weakens it. `__Host-` makes the browser insist on Secure, Path=/ and no Domain. */
export const cookie = (name: "identity_refresh" | "identity_device" | "identity_bff", value: string, maxAge: number): string =>
  `__Host-${name}=${value}; Path=/; Max-Age=${maxAge}; Secure; HttpOnly; SameSite=Strict`;

/** Needs an exactly listed Origin and our header. Independent of the CORS setup of the Host. */
export const passesCsrf = (headers: IncomingMessage["headers"], allowed: readonly string[]): boolean =>
  typeof headers.origin === "string" && allowed.includes(headers.origin) && headers["x-identity-csrf"] === "1";

export const readCookies = (header: string | undefined): Map<string, string> =>
  new Map((header ?? "").split(";").map((part) => part.trim()).filter(Boolean).map((part) => { const at = part.indexOf("="); return [part.slice(0, at), part.slice(at + 1)]; }));

// --- Server ----------------------------------------------------------------------

export class TestServer {
  readonly seen: Seen[] = [];
  readonly sessions: Session[] = [];
  /** What the Host configured. The module must not depend on it. */
  cors: "exact" | "reflects everything" = "exact";
  outage = false;
  /** Refreshes wait until this many have arrived, so that they really meet. */
  meet = 0;
  #waiting: (() => void)[] = [];
  allowedOrigins: readonly string[] = [APP];
  readonly #bff = new Map<string, Session>();
  #closers: (() => void)[] = [];
  proxyUrl = "";

  async start(): Promise<void> {
    const directory = mkdtempSync(join(tmpdir(), "sp-009-"));
    let key: Buffer; let cert: Buffer;
    try {
      execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1", "-subj", "/CN=example.com",
        "-addext", "subjectAltName=DNS:*.example.com,DNS:example.org,DNS:*.example.com.example.org", "-keyout", join(directory, "key.pem"), "-out", join(directory, "cert.pem")], { stdio: "ignore" });
      [key, cert] = [readFileSync(join(directory, "key.pem")), readFileSync(join(directory, "cert.pem"))];
    } finally { rmSync(directory, { recursive: true }); }
    const https = createServer({ key, cert }, (request, response) => { void this.#handle(request, response); });
    await new Promise<void>((resolve) => { https.listen(0, "127.0.0.1", resolve); });
    const { port } = https.address() as AddressInfo;
    // Every host name leads here, in both browsers and without changing the system. Nothing reaches the internet.
    const proxy = createProxy((_, response) => { response.writeHead(502).end(); });
    proxy.on("connect", (_, client, head) => {
      const upstream = connect(port, "127.0.0.1", () => { client.write("HTTP/1.1 200 OK\r\n\r\n"); upstream.write(head); upstream.pipe(client); client.pipe(upstream); });
      upstream.on("error", () => client.destroy()); client.on("error", () => upstream.destroy());
    });
    await new Promise<void>((resolve) => { proxy.listen(0, "127.0.0.1", resolve); });
    this.proxyUrl = `http://127.0.0.1:${(proxy.address() as AddressInfo).port}`;
    this.#closers = [() => { https.close(); https.closeAllConnections(); }, () => { proxy.close(); proxy.closeAllConnections(); }];
  }
  stop(): void { for (const close of this.#closers) close(); }

  async #handle(request: IncomingMessage, response: ServerResponse): Promise<void> {
    const host = request.headers.host ?? "";
    const path = (request.url ?? "/").split("?")[0]!;
    const cookies = readCookies(request.headers.cookie);
    const seen: Seen = { method: request.method ?? "", host, path, origin: request.headers.origin, cookies: [...cookies.keys()], status: 0, code: undefined };
    this.seen.push(seen);
    for await (const _ of request); // the body does not matter here
    if (this.meet > 0 && path === "/sessions/refresh" && request.method === "POST") {
      await new Promise<void>((resolve) => { this.#waiting.push(resolve); if (this.#waiting.length === this.meet) { this.meet = 0; for (const go of this.#waiting.splice(0)) go(); } });
    }
    const answer = (status: number, body?: { code?: string } & Record<string, unknown>, setCookies: string[] = []) => {
      seen.status = status; seen.code = body?.code;
      if (setCookies.length) response.setHeader("Set-Cookie", setCookies);
      response.writeHead(status, { "Cache-Control": "no-store", ...(body ? { "Content-Type": "application/json" } : {}) }).end(body && JSON.stringify(body));
    };
    const page = (html: string) => { seen.status = 200; response.writeHead(200, { "Content-Type": "text/html; charset=utf-8" }).end(`<!doctype html><title>${host}</title>${html}`); };

    if (host === "api.example.com") {
      // CORS is the job of the Host.
      const origin = request.headers.origin;
      if (origin !== undefined && (this.cors === "reflects everything" || origin === APP)) {
        response.setHeader("Access-Control-Allow-Origin", origin); response.setHeader("Access-Control-Allow-Credentials", "true"); response.setHeader("Vary", "Origin");
        response.setHeader("Access-Control-Allow-Headers", "content-type, authorization, x-identity-csrf");
      }
      if (request.method === "OPTIONS") return answer(204);
      if (path.startsWith("/native/")) return origin === undefined ? answer(200, { transport: "NATIVE_TOKEN" }) : answer(403, { code: "CSRF_REJECTED" });
      return this.#module(request, path, cookies, answer);
    }
    if (host === "app.example.com" && path.startsWith("/bff/")) return this.#host(request, path, cookies, answer);
    return page(host === "app.example.com" ? "<h1>Product</h1>" : `<h1>Attack</h1><form id="f" method="post" enctype="text/plain"><input name='{"email":"a@example.com","x":"' value='"}'></form>`);
  }

  #login(): Session { const session: Session = { id: randomUUID(), current: randomBytes(32).toString("base64url"), used: new Set(), live: true, created: Date.now() }; this.sessions.push(session); return session; }
  #find(token: string | undefined): Session | undefined { return token === undefined ? undefined : this.sessions.find((s) => s.current === token || s.used.has(token)); }

  #module(request: IncomingMessage, path: string, cookies: Map<string, string>, answer: (status: number, body?: { code?: string } & Record<string, unknown>, cookies?: string[]) => void): void {
    const accessToken = () => `access-${randomUUID()}`;
    const clear = cookie("identity_refresh", "", 0);
    const presented = cookies.get("__Host-identity_refresh");
    if (request.method !== "POST") return answer(404, { code: "RESOURCE_NOT_FOUND" });
    if (!passesCsrf(request.headers, this.allowedOrigins)) return answer(403, { code: "CSRF_REJECTED" });
    const old = this.#find(presented);
    switch (path) {
      case "/auth/login": {
        const session = this.#login();
        if (old) old.live = false; // REPLACED
        const device = cookies.get("__Host-identity_device") ?? randomBytes(32).toString("base64url");
        return answer(200, { transport: "BROWSER_COOKIE", accessToken: accessToken(), expiresIn: 300 }, [cookie("identity_refresh", session.current, ABSOLUTE_SECONDS), cookie("identity_device", device, DEVICE_SECONDS)]);
      }
      case "/sessions/refresh": {
        if (this.outage) return answer(503, { code: "IDENTITY_UNAVAILABLE", retrySafe: true });
        if (!old?.live) return answer(401, { code: "SESSION_INVALID" }, [clear]);
        if (old.used.has(presented!)) { old.live = false; return answer(401, { code: "SESSION_INVALID" }, [clear]); }
        old.used.add(presented!); old.current = randomBytes(32).toString("base64url");
        return answer(200, { transport: "BROWSER_COOKIE", accessToken: accessToken(), expiresIn: 300 }, [cookie("identity_refresh", old.current, Math.floor((old.created - Date.now()) / 1000) + ABSOLUTE_SECONDS)]);
      }
      case "/sessions/logout": if (old) old.live = false; return answer(204, undefined, [clear]);
      default: return answer(404, { code: "RESOURCE_NOT_FOUND" });
    }
  }

  /** The Host as BFF: it keeps the tokens, the browser gets a random secret. */
  #host(request: IncomingMessage, path: string, cookies: Map<string, string>, answer: (status: number, body?: { code?: string } & Record<string, unknown>, cookies?: string[]) => void): void {
    const digest = (secret: string) => createHash("sha256").update(secret).digest("hex");
    const session = this.#bff.get(digest(cookies.get("__Host-identity_bff") ?? ""));
    if (request.method === "GET") return path === "/bff/me" ? (session?.live ? answer(200, { session: "live" }) : answer(401, { code: "SESSION_INVALID" })) : answer(404);
    if (!passesCsrf(request.headers, this.allowedOrigins)) return answer(403, { code: "CSRF_REJECTED" });
    if (path === "/bff/login") {
      const secret = randomBytes(32).toString("base64url");
      this.#bff.set(digest(secret), this.#login());
      return answer(200, { transport: "WEB_BFF" }, [cookie("identity_bff", secret, ABSOLUTE_SECONDS)]);
    }
    if (!session?.live) return answer(401, { code: "SESSION_INVALID" });
    if (path === "/bff/logout") { session.live = false; return answer(204, undefined, [cookie("identity_bff", "", 0)]); }
    return answer(200, { changed: true });
  }
}
