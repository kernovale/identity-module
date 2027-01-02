// The reference application behind local HTTPS, with the host names that browsers need to apply their rules for cookies.
//
//   app.example.com      page of the product. With WEB_BFF also its API, on the same origin
//   api.example.com      the API with the profiles BROWSER_COOKIE and NATIVE_TOKEN
//   other.example.com    another application of the same site, as an attacker who took it over
//   anything else        foreign sites
//
// The names need a public ending, see SP-009. A local proxy leads all of them here, so nothing reaches the internet.
import { Buffer } from "node:buffer";
import { createServer as createProxy, request as forward, type IncomingHttpHeaders, type IncomingMessage, type ServerResponse } from "node:http";
import { createServer } from "node:https";
import { connect, type AddressInfo } from "node:net";
import { createCertificate, createSmtpServer, readMail } from "../../packages/identity-node/test/smtp-server.js";
import { admin } from "../../packages/identity-prisma/test/server.js";
import { createDatabase } from "../../packages/identity-prisma/test/support.js";
import { exampleIn } from "../database/processes.js";

export const APP = "https://app.example.com";
export const API = "https://api.example.com";
export const SIBLING = "https://other.example.com";
export const FOREIGN = "https://example.org";

/** One request as the server saw it. */
export interface Seen { readonly method: string; readonly host: string; readonly path: string; readonly url: string; readonly referer: string; readonly origin: string | undefined; readonly cookies: readonly string[]; status: number; code: unknown }
/** What the Host configured for CORS. The module must not depend on it. */
export type Cors = "exact" | "reflects everything";

export async function createWorld() {
  const [db, smtp, certificate] = [await createDatabase(), await createSmtpServer(), await createCertificate("example.com")];
  const example = exampleIn();
  const environment = { ...await example.environment(db.url("runtime"), smtp.port), WEB_ORIGIN: APP, IDENTITY_CONFIRMATION_PAGE: `${APP}/verify`, IDENTITY_TRUSTED_PROXIES: "127.0.0.1" };
  const processes = { direct: example.run("api", environment), bff: example.run("api", { ...environment, WEB_PROFILE: "WEB_BFF" }), worker: example.run("worker", environment) };
  await processes.worker.event("WORKER_STARTED");
  const [direct, bff] = [Number((await processes.direct.event("API_STARTED"))["port"]), Number((await processes.bff.event("API_STARTED"))["port"])];

  const world = {
    db, seen: [] as Seen[], cors: "exact" as Cors,
    /** The next requests to this path wait until so many have arrived. */
    meet: { path: "", count: 0 },
    /** Every test is another client, or the limits of one address would stop the later ones. */
    client: 1,
    /** All that the processes printed. */
    output: () => Object.values(processes).map(({ output }) => output.text).join("\n"),
    last: (path: string) => world.seen.filter((item) => item.path === path && item.method === "POST").at(-1),
    /** The proof in the link of the last mail. */
    link: () => /https:\S+/.exec(readMail(smtp.mails.at(-1)?.data ?? "").text)?.[0] ?? "",
    mails: smtp.mails,
    sessions: () => db.query<{ session_id: string; reason: string | null }>("SELECT session_id, revoked_reason AS reason FROM identity.sessions ORDER BY created_at, session_id"),
    tokens: async () => (await db.query("SELECT 1 FROM identity.refresh_tokens")).length,
    async outage<T>(work: () => Promise<T>): Promise<T> {
      await admin(`ALTER DATABASE ${db.name} ALLOW_CONNECTIONS false`);
      try {
        await admin(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '${db.name}'`);
        return await work();
      } finally {
        await admin(`ALTER DATABASE ${db.name} ALLOW_CONNECTIONS true`);
      }
    },
    proxyUrl: "",
    async close() {
      for (const server of [https, proxy]) { server.close(); server.closeAllConnections(); }
      example.kill();
      await smtp.close();
      await db.close();
    },
  };

  const waiting: (() => void)[] = [];
  async function handle(request: IncomingMessage, response: ServerResponse): Promise<void> {
    const { host = "", origin, referer = "", cookie = "" } = request.headers;
    const path = (request.url ?? "/").replace(/\?.*$/s, "");
    const seen: Seen = { method: request.method ?? "", host, path, url: request.url ?? "", referer, origin, cookies: cookie.split(";").map((part) => part.trim().split("=")[0] ?? "").filter(Boolean), status: 200, code: undefined };
    world.seen.push(seen);
    const chunks: Buffer[] = [];
    for await (const chunk of request) chunks.push(chunk as Buffer);

    const port = host === "api.example.com" && path !== "/" ? direct : host === "app.example.com" && /^\/(?:api|native|notes)\b/.test(path) ? bff : undefined;
    if (port === undefined) {
      response.writeHead(200, { "content-type": "text/html; charset=utf-8" }).end(`<!doctype html><title>${host}</title><form method="post" enctype="text/plain"><input name='{"email":"owner@example.test","password":"violet harbour lantern","x":"' value='"}'></form>`);
      return;
    }
    const reflects = world.cors === "reflects everything" && origin !== undefined;
    const reflected: Record<string, string> = reflects ? { "access-control-allow-origin": origin, "access-control-allow-credentials": "true", "access-control-allow-headers": "content-type, authorization, x-identity-csrf", vary: "Origin" } : {};
    if (reflects && request.method === "OPTIONS") { response.writeHead(204, reflected).end(); return; }
    if (world.meet.count > 0 && world.meet.path === path && request.method === "POST") {
      await new Promise<void>((done) => {
        waiting.push(done);
        if (waiting.length === world.meet.count) { world.meet.count = 0; for (const go of waiting.splice(0)) go(); }
      });
    }
    const { status, headers, body } = await new Promise<{ status: number; headers: IncomingHttpHeaders; body: Buffer }>((done, fail) => {
      const upstream = forward({ host: "127.0.0.1", port, path: request.url, method: request.method, headers: { ...request.headers, "x-forwarded-for": `203.0.113.${String(world.client)}` }, agent: false }, (answer) => {
        const parts: Buffer[] = [];
        answer.on("data", (part: Buffer) => { parts.push(part); }).on("end", () => { done({ status: answer.statusCode ?? 0, headers: answer.headers, body: Buffer.concat(parts) }); });
      }).on("error", fail);
      upstream.end(Buffer.concat(chunks));
    });
    seen.status = status;
    if (/json/.test(headers["content-type"] ?? "")) seen.code = (JSON.parse(body.toString()) as { code?: unknown }).code;
    response.writeHead(status, { ...headers, ...reflected }).end(body);
  }
  const https = createServer(certificate, (request, response) => { handle(request, response).catch(() => { response.destroy(); }); });
  await new Promise<void>((done) => { https.listen(0, "127.0.0.1", done); });
  const { port } = https.address() as AddressInfo;
  const proxy = createProxy((_, response) => { response.writeHead(502).end(); });
  proxy.on("connect", (_, client, head) => {
    const upstream = connect(port, "127.0.0.1", () => { client.write("HTTP/1.1 200 OK\r\n\r\n"); upstream.write(head); upstream.pipe(client); client.pipe(upstream); });
    upstream.on("error", () => { client.destroy(); });
    client.on("error", () => { upstream.destroy(); });
  });
  await new Promise<void>((done) => { proxy.listen(0, "127.0.0.1", done); });
  world.proxyUrl = `http://127.0.0.1:${String((proxy.address() as AddressInfo).port)}`;
  return world;
}
export type World = Awaited<ReturnType<typeof createWorld>>;
